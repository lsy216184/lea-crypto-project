#pragma once

#include <openssl/x509.h>

#include <string>
#include <utility>
#include <vector>

// ============================================================================
// 파일 입출력 관련 함수
// ============================================================================

// 파일을 바이너리 모드로 읽어서 바이트 벡터로 반환
// throws:
//   std::runtime_error: 파일을 열 수 없는 경우
std::vector<unsigned char> ReadFile(const std::string& filename);

// ============================================================================
// 인증서 관련 함수
// ============================================================================

// PEM 형식의 인증서 파일을 읽어서 X509 객체로 반환
// throws:
//   std::runtime_error: 파일을 열 수 없거나 인증서를 읽을 수 없는 경우
X509* ReadCertificateFromFile(const std::string& certificate_file);

// 메모리에 있는 PEM 형식의 인증서 데이터를 X509 객체로 변환
// throws:
//  std::runtime_error 인증서 데이터를 읽을 수 없는 경우
X509* ReadCertificateFromMemory(const std::vector<unsigned char>& cert_data);

// 인증서 파일에서 공개키를 추출
EVP_PKEY* ExtractPubKeyFromCertificate(const std::string& certificate_file);

// X509 인증서에서 공개키를 추출
// throws:
//   std::runtime_error: 공개키를 추출할 수 없는 경우
EVP_PKEY* ExtractPubKeyFromX509(X509* cert);

// 인증서의 유효성을 검증
bool VerifyCertificate(X509* cert, EVP_PKEY* ca_pub_key) noexcept;

// X509 인증서 객체 메모리 해제
void ClearCertificate(X509* cert) noexcept;

// ============================================================================
// 키 관리 관련 함수
// ============================================================================

// PEM 형식의 개인키 파일을 읽어서 EVP_PKEY 객체로 반환
// throws:
//   std::runtime_error: 파일을 열 수 없거나 개인키를 읽을 수 없는 경우
EVP_PKEY* ReadPrivateKeyFromFile(const std::string& private_key_file);

// PEM 형식의 공개키 파일을 읽어서 EVP_PKEY 객체로 반환
// throws:
//   std::runtime_error 파일을 열 수 없거나 공개키를 읽을 수 없는 경우
EVP_PKEY* ReadPublicKeyFromFile(const std::string& public_key_file);

// EVP_PKEY 객체를 PEM 형식의 바이트 벡터로 변환
std::vector<uint8_t> EVP_PKEYToPEM(const EVP_PKEY* key) noexcept;

// PEM 형식의 바이트 벡터를 EVP_PKEY 객체로 변환
EVP_PKEY* PEMToEVP_PKEY(const std::vector<uint8_t>& pem_data) noexcept;

// EVP_PKEY 객체 메모리 해제
void ClearKey(EVP_PKEY* key) noexcept;

// ============================================================================
// 디지털 서명 관련 함수
// ============================================================================

// 메시지에 대한 디지털 서명을 생성
bool GenerateSignature(const EVP_PKEY* key,
                       const std::vector<unsigned char>& message,
                       std::vector<unsigned char>& signature) noexcept;

// 디지털 서명의 유효성을 검증
bool VerifySignature(const EVP_PKEY* key,
                     const std::vector<unsigned char>& message,
                     const std::vector<unsigned char>& signature) noexcept;

// ============================================================================
// 키 유도 관련 함수
// ============================================================================

// ECDHE를 위한 임시 키 쌍 생성 (NIST P-256 곡선 사용)
std::pair<EVP_PKEY*, EVP_PKEY*> GenerateEphemeralKeyPair() noexcept;

// ECDH를 사용하여 공유 비밀키(shared secret key) 생성
std::vector<uint8_t> GenerateECDH(const EVP_PKEY* local_private_key,
                                  const EVP_PKEY* peer_public_key) noexcept;

// 공유 비밀키(shared secret key)로부터 초기 비밀키(early secret) 생성
std::vector<uint8_t> DeriveEarlySecret(
    const std::vector<uint8_t>& shared_key) noexcept;

// 초기 비밀키로부터 클라이언트와 서버의 트래픽 키 생성
bool DeriveTrafficKeys(const std::vector<uint8_t>& early_secret,
                       std::vector<uint8_t>& client_traffic_key,
                       std::vector<uint8_t>& server_traffic_key) noexcept;

// 트래픽 키로부터 초기화 벡터(IV) 생성
std::vector<uint8_t> GenerateIV(const std::vector<uint8_t>& traffic_key,
                                size_t iv_size = 7) noexcept;