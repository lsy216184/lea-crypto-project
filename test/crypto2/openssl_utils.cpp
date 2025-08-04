#include "openssl_utils.hpp"

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

EVP_PKEY* LoadPrivateKeyFromMemory(
    const std::vector<unsigned char>& private_key);
EVP_PKEY* LoadPublicKeyFromMemory(const std::vector<unsigned char>& public_key);
// 초기 비밀키(early secret)로부터 트래픽 키 생성
std::vector<uint8_t> ExpandTrafficKey(const std::vector<uint8_t>& early_secret,
                                       const std::string& label) noexcept;

// ============================================================================
// 파일 입출력 관련 함수
// ============================================================================

// 파일을 바이너리 모드로 읽어서 바이트 벡터로 반환합니다.
//
// Args:
//   filename: 읽을 파일 경로
// Returns:
//   파일 내용을 담은 바이트 벡터
// Throws:
//   std::runtime_error: 파일을 열 수 없는 경우
std::vector<unsigned char> ReadFile(const std::string& filename) {
  std::ifstream file(filename, std::ios::binary);
  if (!file) {
    throw std::runtime_error("파일을 열 수 없습니다: " + filename);
  }

  return std::vector<unsigned char>(std::istreambuf_iterator<char>(file),
                                    std::istreambuf_iterator<char>());
}

// ============================================================================
// 인증서 관련 함수
// ============================================================================

// PEM 형식의 인증서 파일을 읽어서 X509 객체로 반환합니다.
//
// Args:
//   certificate_file: 인증서 파일 경로
//
// Returns:
//   X509 인증서 객체
//
// Throws:
//   std::runtime_error: 파일을 열 수 없거나 인증서를 읽을 수 없는 경우
X509* ReadCertificateFromFile(const std::string& certificate_file) {
  FILE* fp = fopen(certificate_file.c_str(), "r");
  if (!fp) {
    throw std::runtime_error("인증서 파일을 열 수 없습니다");
  }

  // X509 인증서 읽기
  X509* cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
  fclose(fp);

  if (!cert) {
    throw std::runtime_error("인증서를 읽을 수 없습니다");
  }

  return cert;
}

// 메모리에 있는 PEM 형식의 인증서 데이터를 X509 객체로 변환합니다.
//
// Args:
//   cert_data: 인증서 데이터
//
// Returns:
//   X509 인증서 객체
//
// Throws:
//   std::runtime_error: 인증서 데이터를 읽을 수 없는 경우
X509* ReadCertificateFromMemory(const std::vector<unsigned char>& cert_data) {
  BIO* bio = BIO_new_mem_buf(cert_data.data(), cert_data.size());
  if (!bio) {
    throw std::runtime_error("BIO 객체를 생성할 수 없습니다");
  }

  // 메모리에서 X509 인증서 읽기
  X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);

  if (!cert) {
    throw std::runtime_error("인증서 데이터를 읽을 수 없습니다");
  }

  return cert;
}

// 인증서 파일에서 공개키를 추출합니다.
//
// Args:
//   certificate_file: 인증서 파일 경로
//
// Returns:
//   추출된 공개키 (EVP_PKEY 객체)
EVP_PKEY* ExtractPubKeyFromCertificate(const std::string& certificate_file) {
  X509* certificate = ReadCertificateFromFile(certificate_file);
  if (certificate == nullptr) {
    std::cerr << "ExtractPubKeyFromCertificate failed: certificate is nullptr"
              << std::endl;
    return nullptr;
  }
  EVP_PKEY* public_key = ExtractPubKeyFromX509(certificate);
  ClearCertificate(certificate);

  return public_key;
}

// X509 인증서에서 공개키를 추출합니다.
//
// Args:
//   cert: X509 인증서 객체
//
// Returns:
//   추출된 공개키 (EVP_PKEY 객체)
//
// Throws:
//   std::runtime_error: 공개키를 추출할 수 없는 경우
EVP_PKEY* ExtractPubKeyFromX509(X509* cert) {
  // 인증서에서 공개키 추출
  EVP_PKEY* public_key = X509_get_pubkey(cert);

  if (!public_key) {
    throw std::runtime_error("공개키를 추출할 수 없습니다");
  }

  return public_key;
}

// 인증서의 유효성을 검증합니다.
//
// Args:
//   cert: 검증할 인증서
//   ca_pub_key: CA의 공개키
//
// Returns:
//   검증 성공 여부
bool VerifyCertificate(X509* cert, EVP_PKEY* ca_pub_key) noexcept {
  int result = X509_verify(cert, ca_pub_key);
  return (result == 1);
}

// X509 인증서 객체의 메모리를 해제합니다.
//
// Args:
//   cert: 해제할 X509 인증서 객체
void ClearCertificate(X509* cert) noexcept {
  if (cert) {
    X509_free(cert);
    cert = nullptr;
  }
}

// ============================================================================
// 키 관리 관련 함수
// ============================================================================

// PEM 형식의 개인키 파일을 읽어서 EVP_PKEY 객체로 반환합니다.
//
// Args:
//   private_key_file: 개인키 파일 경로
//
// Returns:
//   EVP_PKEY 객체
//
// Throws:
//   std::runtime_error: 파일을 열 수 없거나 개인키를 읽을 수 없는 경우
EVP_PKEY* ReadPrivateKeyFromFile(const std::string& private_key_file) {
  auto private_key = ReadFile(private_key_file);
  return LoadPrivateKeyFromMemory(private_key);
}

// PEM 형식의 공개키 파일을 읽어서 EVP_PKEY 객체로 반환합니다.
//
// Args:
//   public_key_file: 공개키 파일 경로
//
// Returns:
//   EVP_PKEY 객체
//
// Throws:
//   std::runtime_error: 파일을 열 수 없거나 공개키를 읽을 수 없는 경우
EVP_PKEY* ReadPublicKeyFromFile(const std::string& public_key_file) {
  auto public_key = ReadFile(public_key_file);
  return LoadPublicKeyFromMemory(public_key);
}

// 메모리에 있는 PEM 형식의 개인키 데이터를 EVP_PKEY 객체로 변환합니다.
//
// Args:
//   private_key: 개인키 데이터
//
// Returns:
//   EVP_PKEY 객체
//
// Throws:
//   std::runtime_error: 개인키를 읽을 수 없는 경우
EVP_PKEY* LoadPrivateKeyFromMemory(
    const std::vector<unsigned char>& private_key) {
  BIO* bio = BIO_new_mem_buf(private_key.data(), private_key.size());
  if (!bio) {
    throw std::runtime_error("BIO 객체를 생성할 수 없습니다");
  }

  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);

  if (!key) {
    throw std::runtime_error("개인키를 읽을 수 없습니다");
  }

  return key;
}

// 메모리에 있는 PEM 형식의 공개키 데이터를 EVP_PKEY 객체로 변환합니다.
//
// Args:
//   public_key: 공개키 데이터
//
// Returns:
//   EVP_PKEY 객체
//
// Throws:
//   std::runtime_error: 공개키를 읽을 수 없는 경우
EVP_PKEY* LoadPublicKeyFromMemory(
    const std::vector<unsigned char>& public_key) {
  BIO* bio = BIO_new_mem_buf(public_key.data(), public_key.size());
  if (!bio) {
    throw std::runtime_error("BIO 객체를 생성할 수 없습니다");
  }

  EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);

  if (!key) {
    throw std::runtime_error("공개키를 읽을 수 없습니다");
  }

  return key;
}

// EVP_PKEY 객체를 PEM 형식의 바이트 벡터로 변환합니다.
//
// Args:
//   key: 변환할 EVP_PKEY 객체
//
// Returns:
//   PEM 형식의 바이트 벡터
std::vector<uint8_t> EVP_PKEYToPEM(const EVP_PKEY* key) noexcept {
  if (!key) {
    return {};
  }

  BIO* bio = BIO_new(BIO_s_mem());
  if (!bio) {
    return {};
  }

  if (PEM_write_bio_PUBKEY(bio, const_cast<EVP_PKEY*>(key)) != 1) {
    BIO_free(bio);
    return {};
  }

  // BIO에서 데이터 읽기
  BUF_MEM* buf_mem;
  BIO_get_mem_ptr(bio, &buf_mem);

  std::vector<uint8_t> result(buf_mem->data, buf_mem->data + buf_mem->length);

  BIO_free(bio);
  return result;
}

// PEM 형식의 바이트 벡터를 EVP_PKEY 객체로 변환합니다.
//
// Args:
//   pem_data: PEM 형식의 바이트 벡터
//
// Returns:
//   EVP_PKEY 객체
EVP_PKEY* PEMToEVP_PKEY(const std::vector<uint8_t>& pem_data) noexcept {
  if (pem_data.empty()) {
    return nullptr;
  }

  BIO* bio = BIO_new_mem_buf(pem_data.data(), pem_data.size());
  if (!bio) {
    return nullptr;
  }

  EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);

  return key;
}

// EVP_PKEY 객체의 메모리를 해제합니다.
// key: 해제할 EVP_PKEY 객체
void ClearKey(EVP_PKEY* key) noexcept {
  if (key) {
    EVP_PKEY_free(key);
    key = nullptr;
  }
}

// ============================================================================
// 디지털 서명 관련 함수
// ============================================================================

// 메시지에 대한 디지털 서명을 생성합니다.
//
// Args:
//   key: 서명에 사용할 개인키
//   message: 서명할 메시지
//   signature: 생성된 서명을 저장할 벡터
//
// Returns:
//   서명 생성 성공 여부
bool GenerateSignature(const EVP_PKEY* key,
                       const std::vector<unsigned char>& message,
                       std::vector<unsigned char>& signature) noexcept {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx) {
    std::cerr << "서명 컨텍스트를 생성할 수 없습니다" << std::endl;
    return false;
  }

  try {
    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr,
                           const_cast<EVP_PKEY*>(key)) != 1) {
      throw std::runtime_error("서명 초기화 실패");
    }

    if (EVP_DigestSignUpdate(ctx, message.data(), message.size()) != 1) {
      throw std::runtime_error("메시지 업데이트 실패");
    }

    // 첫 번째 호출: 필요한 버퍼 크기를 얻기 위함
    size_t required_size = 0;
    if (EVP_DigestSignFinal(ctx, nullptr, &required_size) != 1) {
      throw std::runtime_error("서명 크기 확인 실패");
    }

    // 버퍼 할당
    signature.resize(required_size);

    // 두 번째 호출: 실제 서명 데이터 생성
    size_t final_size = required_size;  // 실제 서명 크기를 저장할 변수
    if (EVP_DigestSignFinal(ctx, signature.data(), &final_size) != 1) {
      throw std::runtime_error("서명 생성 실패");
    }

    // 실제 크기로 벡터 크기 조정 (필요한 경우)
    if (final_size != required_size) {
      signature.resize(final_size);
    }

    EVP_MD_CTX_free(ctx);
    return true;

  } catch (...) {
    EVP_MD_CTX_free(ctx);
    return false;
  }
}

// 디지털 서명의 유효성을 검증합니다.
//
// Args:
//   key: 검증에 사용할 공개키
//   message: 원본 메시지
//   signature: 검증할 서명
//
// Returns:
//   검증 성공 여부
bool VerifySignature(const EVP_PKEY* key,
                     const std::vector<unsigned char>& message,
                     const std::vector<unsigned char>& signature) noexcept {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx) {
    std::cerr << "서명 검증 컨텍스트를 생성할 수 없습니다" << std::endl;
    return false;
  }

  try {
    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr,
                             const_cast<EVP_PKEY*>(key)) != 1) {
      throw std::runtime_error("서명 검증 초기화 실패");
    }

    if (EVP_DigestVerifyUpdate(ctx, message.data(), message.size()) != 1) {
      throw std::runtime_error("메시지 업데이트 실패");
    }

    // 서명 검증
    int result = EVP_DigestVerifyFinal(ctx, signature.data(), signature.size());
    EVP_MD_CTX_free(ctx);

    return (result == 1);
  } catch (...) {
    EVP_MD_CTX_free(ctx);
    return false;
  }
}

// ============================================================================
// 키 유도 관련 함수
// ============================================================================

// ECDHE를 위한 임시 키 쌍 생성 (NIST P-256 곡선 사용)
//
// Returns:
//   {개인키, 공개키} 쌍
std::pair<EVP_PKEY*, EVP_PKEY*> GenerateEphemeralKeyPair() noexcept {
  // EC 키 생성을 위한 컨텍스트 생성
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!ctx) {
    return {nullptr, nullptr};
  }

  // 키 생성 초기화
  if (EVP_PKEY_keygen_init(ctx) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return {nullptr, nullptr};
  }

  // NIST P-256 곡선 사용 (secp256r1)
  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return {nullptr, nullptr};
  }

  // 개인키 생성
  EVP_PKEY* private_key = nullptr;
  if (EVP_PKEY_keygen(ctx, &private_key) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return {nullptr, nullptr};
  }

  // 공개키 추출
  EVP_PKEY* public_key = nullptr;
  BIO* bio = BIO_new(BIO_s_mem());
  if (!bio) {
    EVP_PKEY_free(private_key);
    EVP_PKEY_CTX_free(ctx);
    return {nullptr, nullptr};
  }

  if (PEM_write_bio_PUBKEY(bio, private_key) <= 0) {
    BIO_free(bio);
    EVP_PKEY_free(private_key);
    EVP_PKEY_CTX_free(ctx);
    return {nullptr, nullptr};
  }

  // BIO에서 공개키 읽기
  public_key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  EVP_PKEY_CTX_free(ctx);

  if (!public_key) {
    EVP_PKEY_free(private_key);
    return {nullptr, nullptr};
  }

  return {private_key, public_key};
}

// ECDH를 사용하여 shared secret key를 생성합니다.
//
// Args:
//   local_private_key: 로컬 개인키
//   peer_public_key: 피어의 공개키
//
// Returns:
//   생성된 shared secret key
std::vector<uint8_t> GenerateECDH(const EVP_PKEY* local_private_key,
                                  const EVP_PKEY* peer_public_key) noexcept {
  EVP_PKEY_CTX* ctx =
      EVP_PKEY_CTX_new(const_cast<EVP_PKEY*>(local_private_key), nullptr);
  std::vector<uint8_t> shared_secret;
  size_t secret_len = 0;

  if (EVP_PKEY_derive_init(ctx) <= 0 ||
      EVP_PKEY_derive_set_peer(ctx, const_cast<EVP_PKEY*>(peer_public_key)) <=
          0 ||
      EVP_PKEY_derive(ctx, nullptr, &secret_len) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return {};
  }

  shared_secret.resize(secret_len);
  if (EVP_PKEY_derive(ctx, shared_secret.data(), &secret_len) <= 0) {
    shared_secret.clear();
  }

  // 리소스 해제
  EVP_PKEY_CTX_free(ctx);

  return shared_secret;
}

// shared secret key로부터 초기 비밀키(early secret) 생성
//
// Args:
//   shared_key: shared secret key
// Returns:
//   생성된 early secret
std::vector<uint8_t> DeriveEarlySecret(
    const std::vector<uint8_t>& shared_key) noexcept {
  // EVP_PKEY_CTX 생성
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kdf_ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);

  if (!kdf_ctx) {
    return {};
  }

  // KDF 초기화
  if (EVP_PKEY_derive_init(kdf_ctx.get()) <= 0) {
    return {};
  }

  // KDF 알고리즘으로 HKDF 설정
  if (EVP_PKEY_CTX_set_hkdf_md(kdf_ctx.get(), EVP_sha256()) <= 0) {
    return {};
  }

  // 입력 키 설정 (shared secret)
  if (EVP_PKEY_CTX_set1_hkdf_key(kdf_ctx.get(), shared_key.data(),
                                 shared_key.size()) <= 0) {
    return {};
  }

  // salt 설정 (빈 salt 사용)
  if (EVP_PKEY_CTX_set1_hkdf_salt(kdf_ctx.get(), nullptr, 0) <= 0) {
    return {};
  }

  // info 설정 (빈 info 사용)
  if (EVP_PKEY_CTX_add1_hkdf_info(kdf_ctx.get(), nullptr, 0) <= 0) {
    return {};
  }

  // 출력 키 생성 (32바이트)
  std::vector<uint8_t> early_secret(32);
  size_t out_len = 32;

  if (EVP_PKEY_derive(kdf_ctx.get(), early_secret.data(), &out_len) <= 0) {
    return {};
  }

  return early_secret;
}

// early secret key로부터 트래픽 키를 생성합니다.
//
// Args:
//   early_secret: early secret key
//   label: traffic key label
// Returns:
//   생성된 traffic key
std::vector<uint8_t> ExpandTrafficKey(const std::vector<uint8_t>& early_secret,
                                       const std::string& label) noexcept {
  // EVP_PKEY_CTX 생성
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kdf_ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);

  if (!kdf_ctx) {
    return {};
  }

  // KDF 초기화
  if (EVP_PKEY_derive_init(kdf_ctx.get()) <= 0) {
    return {};
  }

  // KDF 알고리즘으로 HKDF 설정
  if (EVP_PKEY_CTX_set_hkdf_md(kdf_ctx.get(), EVP_sha256()) <= 0) {
    return {};
  }

  // 입력 키 설정 (early secret)
  if (EVP_PKEY_CTX_set1_hkdf_key(kdf_ctx.get(), early_secret.data(),
                                 early_secret.size()) <= 0) {
    return {};
  }

  // label 설정
  if (EVP_PKEY_CTX_add1_hkdf_info(
          kdf_ctx.get(), reinterpret_cast<const unsigned char*>(label.c_str()),
          label.length()) <= 0) {
    return {};
  }

  // 출력 키 생성 (16바이트)
  std::vector<uint8_t> traffic_key(16);
  size_t out_len = 16;

  if (EVP_PKEY_derive(kdf_ctx.get(), traffic_key.data(), &out_len) <= 0) {
    return {};
  }

  return traffic_key;
}

// early secret key로부터 클라이언트와 서버의 traffic key를 생성합니다.
//
// Args:
//   early_secret: early secret key
//   client_traffic_key: 클라이언트 traffic key를 저장할 벡터
//   server_traffic_key: 서버 traffic key를 저장할 벡터
//
// Returns:
//   키 생성 성공 여부
bool DeriveTrafficKeys(const std::vector<uint8_t>& early_secret,
                       std::vector<uint8_t>& client_traffic_key,
                       std::vector<uint8_t>& server_traffic_key) noexcept {
  // client traffic key 생성
  client_traffic_key = ExpandTrafficKey(early_secret, "client traffic key ");
  if (client_traffic_key.empty()) {
    return false;
  }

  // server traffic key 생성
  server_traffic_key = ExpandTrafficKey(early_secret, "server traffic key ");
  if (server_traffic_key.empty()) {
    return false;
  }

  return true;
}

// traffic key로부터 초기화 벡터(IV)를 생성합니다.
//
// Args:
//   traffic_key: traffic key
//   iv_size: 생성할 IV의 크기 (기본값: 7)
//
// Returns:
//   생성된 IV
std::vector<uint8_t> GenerateIV(const std::vector<uint8_t>& traffic_key,
                                size_t iv_size) noexcept {
  // EVP_PKEY_CTX 생성
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kdf_ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);

  if (!kdf_ctx) {
    return {};
  }

  // KDF 초기화
  if (EVP_PKEY_derive_init(kdf_ctx.get()) <= 0) {
    return {};
  }

  // KDF 알고리즘으로 HKDF 설정
  if (EVP_PKEY_CTX_set_hkdf_md(kdf_ctx.get(), EVP_sha256()) <= 0) {
    return {};
  }

  // 입력 키 설정 (traffic key)
  if (EVP_PKEY_CTX_set1_hkdf_key(kdf_ctx.get(), traffic_key.data(),
                                 traffic_key.size()) <= 0) {
    return {};
  }

  // label 설정
  const std::string label = "iv ";
  if (EVP_PKEY_CTX_add1_hkdf_info(
          kdf_ctx.get(), reinterpret_cast<const unsigned char*>(label.c_str()),
          label.length()) <= 0) {
    return {};
  }

  // 출력 IV 생성 (지정된 크기)
  std::vector<uint8_t> iv(iv_size);
  size_t out_len = iv_size;

  if (EVP_PKEY_derive(kdf_ctx.get(), iv.data(), &out_len) <= 0) {
    return {};
  }

  return iv;
}
