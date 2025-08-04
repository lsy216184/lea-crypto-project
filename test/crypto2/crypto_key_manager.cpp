#include "crypto_key_manager.hpp"

#include <openssl/pem.h>
#include <openssl/rand.h>

#include <chrono>
#include <ctime>
#include <fstream>
#include <iostream>
#include <memory>

#include "lea/lea.h"
#include "openssl_utils.hpp"

namespace {
// UTC 현재 시간을 20230415120000.000Z 형식으로 리턴
std::vector<uint8_t> GenerateUtcTime() {
  auto now = std::chrono::system_clock::now();
  std::time_t now_time = std::chrono::system_clock::to_time_t(now);
  auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    now.time_since_epoch())
                    .count() %
                1000;

  char time_str[20];
  std::strftime(time_str, sizeof(time_str), "%Y%m%d%H%M%S",
                std::gmtime(&now_time));

  std::string formatted_time =
      std::string(time_str) + "." +
      std::string(3 - std::to_string(now_ms).length(), '0') +
      std::to_string(now_ms) + "Z";

  std::vector<uint8_t> utc_time_vec(formatted_time.begin(),
                                    formatted_time.end());

  return utc_time_vec;
}

std::vector<uint8_t> GenerateVersion() {
  return std::vector<uint8_t>({0, 2, 0});
}
}  // namespace

CryptoKeyManager::~CryptoKeyManager() noexcept { ClearAll(); }

// 키 관리자를 초기화합니다.
//
// Args:
//   self_private_key_file: 개인키 파일 경로
//   ca_certificate_file: CA 인증서 파일 경로
//   is_client: 클라이언트 여부 (기본값: true)
//
// Returns:
//   초기화 성공 여부
bool CryptoKeyManager::Init(const std::string& self_private_key_file,
                            const std::string& ca_certificate_file,
                            bool is_client) noexcept {
  try {
    ClearAll();

    self_private_key_ = ReadPrivateKeyFromFile(self_private_key_file);
    ca_public_key_ = ExtractPubKeyFromCertificate(ca_certificate_file);

    is_client_ = is_client;

    return true;
  } catch (const std::exception& e) {
    std::cerr << "KeyManager::Init failed: " << e.what() << std::endl;
    return false;
  }
}

// 세션 시작 (임시 키 생성)
//
// TCP 연결시 호출하는 함수입니다.
// 임시 키를 생성하고 세션을 시작합니다.
//
// Returns:
//   세션 시작 성공 여부
bool CryptoKeyManager::StartSession() {
  EndSession();

  auto [private_key, public_key] = GenerateEphemeralKeyPair();
  if (private_key && public_key) {
    self_ephemeral_private_key_ = private_key;
    self_ephemeral_public_key_ = public_key;

    return true;
  }

  return false;
}

// 세션 종료 (임시 키 삭제)
//
// TCP 연결 종료시 호출하는 함수입니다.
// 임시 키를 삭제합니다.
void CryptoKeyManager::EndSession() {
  ClearEphemeral();

  client_traffic_key_.clear();
  server_traffic_key_.clear();

  client_iv_key_.clear();
  server_iv_key_.clear();

  client_packet_sequence_number_.store(0);
  server_packet_sequence_number_.store(0);
}

// 인증 필드(서명, 임시 공개키, version, utc_time) 생성
//
// Args:
//   signature: 생성된 서명
//   ephemeral_public_key: 생성된 임시 공개키
//   version: 버전 정보
//   utc_time: UTC 시간
//
// Returns:
//   인증 필드 생성 성공 여부
bool CryptoKeyManager::GenerateAuthFields(
    std::vector<uint8_t>& signature, std::vector<uint8_t>& ephemeral_public_key,
    std::vector<uint8_t>& version, std::vector<uint8_t>& utc_time) {
  if (self_ephemeral_public_key_ == nullptr) {
    std::cerr << "KeyManager::GenerateAuthElements failed: "
                 "self_ephemeral_public_key_ is not initialized"
              << std::endl;
    return false;
  }

  // ephemeral_public_key -> PEM 형식 변환
  ephemeral_public_key = EVP_PKEYToPEM(self_ephemeral_public_key_);
  version = GenerateVersion();
  utc_time = GenerateUtcTime();

  std::vector<uint8_t> message;
  message.insert(message.end(), ephemeral_public_key.begin(),
                 ephemeral_public_key.end());
  message.insert(message.end(), version.begin(), version.end());
  message.insert(message.end(), utc_time.begin(), utc_time.end());

  // signature 생성
  if (!SignMessage(signature, message)) {
    std::cerr
        << "KeyManager::GenerateAuthElements failed: failed to sign message"
        << std::endl;
    return false;
  }

  return true;
}

// 인증 필드(서명, 임시 공개키, version, utc_time) 검증
//
// Args:
//   peer_certificate: 피어 인증서
//   signature: 검증할 서명
//   peer_ephemeral_public_key: 피어의 임시 공개키
//   version: 버전 정보
//   utc_time: UTC 시간
//
// Returns:
//   인증 필드 검증 성공 여부
bool CryptoKeyManager::VerifyAuthFields(
    const std::vector<uint8_t>& peer_certificate,
    const std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& peer_ephemeral_public_key,
    const std::vector<uint8_t>& version,
    const std::vector<uint8_t>& utc_time) noexcept {
  if (peer_certificate.empty() || signature.empty() ||
      peer_ephemeral_public_key.empty() || version.empty() ||
      utc_time.empty()) {
    std::cerr << "KeyManager::CreateTrafficKey failed: invalid arguments"
              << std::endl;
    return false;
  }

  // 상대방 인증서 검증 (CA 인증서, 상대방 인증서 필요) & public key 추출
  EVP_PKEY* temp_peer_public_key = nullptr;
  if (!ValidatePeerCertificate(temp_peer_public_key, peer_certificate)) {
    std::cerr
        << "KeyManager::CreateTrafficKey failed: peer certificate is not valid"
        << std::endl;
    ClearKey(temp_peer_public_key);
    return false;
  }

  // 검증된 public key를 스마트 포인터로 관리
  std::unique_ptr<EVP_PKEY, decltype(&ClearKey)> peer_public_key_guard(
      temp_peer_public_key, ClearKey);

  // 서명 검증
  std::vector<uint8_t> message;
  message.insert(message.end(), peer_ephemeral_public_key.begin(),
                 peer_ephemeral_public_key.end());
  message.insert(message.end(), version.begin(), version.end());
  message.insert(message.end(), utc_time.begin(), utc_time.end());
  if (!VerifyPeerSignature(peer_public_key_guard.get(), message, signature)) {
    std::cerr
        << "KeyManager::CreateTrafficKey failed: peer signature is not valid"
        << std::endl;
    return false;
  }

  // 공유키 생성
  if (!GenerateKeys(peer_ephemeral_public_key)) {
    std::cerr << "KeyManager::CreateTrafficKey failed: failed to create keys"
              << std::endl;
    return false;
  }

  return true;
}

// 메시지 암호화
//
// Args:
//   cipher_message: 암호화된 메시지 출력 버퍼
//   tag: 인증 태그 출력 버퍼
//   message: 암호화할 메시지
//
// Returns:
//   암호화 성공 여부
bool CryptoKeyManager::EncryptMessage(std::vector<uint8_t>& cipher_message,
                                      std::vector<uint8_t>& tag,
                                      const std::vector<uint8_t>& message) {
  if (client_traffic_key_.empty() || server_traffic_key_.empty()) {
    std::cerr
        << "KeyManager::EncryptMessage failed: traffic key is not initialized"
        << std::endl;
    return false;
  }

  std::vector<uint8_t> nonce = GenerateNonce(true);

  LEA_KEY key;
  lea_set_key(&key, GetEncryptKey().data(), GetEncryptKey().size());
  std::cout << "encrypt key: ";
  for (const auto& byte : GetEncryptKey()) {
    std::cout << std::hex << static_cast<int>(byte) << " ";
  }
  std::cout << std::dec << std::endl;

  // 태그 크기(16바이트) 만큼 미리 할당
  tag.resize(16);
  // 암호문은 평문 크기와 동일
  cipher_message.resize(message.size());

  int enc_result = lea_ccm_enc(cipher_message.data(), tag.data(),
                               message.data(), message.size(), tag.size(),
                               nonce.data(), nonce.size(), nullptr, 0, &key);
  if (enc_result != 0) {
    std::cerr << "KeyManager::EncryptMessage failed: lea_ccm_enc failed"
              << std::endl;
    return false;
  }

  return true;
}

// 메시지 복호화
//
// Args:
//   message: 복호화된 메시지
//   tag: 인증 태그
//   cipher_message: 암호화된 메시지
//
// Returns:
//   복호화 성공 여부
bool CryptoKeyManager::DecryptMessage(
    std::vector<uint8_t>& message, const std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& cipher_message) {
  if (client_traffic_key_.empty() || server_traffic_key_.empty()) {
    std::cerr
        << "KeyManager::DecryptMessage failed: traffic key is not initialized"
        << std::endl;
    return false;
  }

  std::vector<uint8_t> nonce = GenerateNonce(false);

  // 복호화된 메시지를 저장할 버퍼 크기 설정
  message.resize(cipher_message.size());

  // decrypt
  LEA_KEY key;
  lea_set_key(&key, GetDecryptKey().data(), GetDecryptKey().size());
  // std::cout << "decrypt key: ";
  // for (const auto& byte : GetDecryptKey()) {
  //   std::cout << std::hex << static_cast<int>(byte) << " ";
  // }
  // std::cout << std::dec << std::endl;

  int dec_result = lea_ccm_dec(message.data(), cipher_message.data(),
                               cipher_message.size(), tag.data(), tag.size(),
                               nonce.data(), nonce.size(), nullptr, 0, &key);
  if (dec_result != 0) {
    std::cerr << "KeyManager::DecryptMessage failed: lea_ccm_dec failed"
              << std::endl;
    return false;
  }

  return true;
}

// 메시지 서명
//
// Args:
//   signature: 생성된 서명
//   message: 서명할 메시지
//
// Returns:
//   서명 성공 여부
bool CryptoKeyManager::SignMessage(
    std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& message) noexcept {
  if (self_private_key_ == nullptr) {
    std::cerr << "KeyManager::SignMessage failed: self_private_key_ is not "
                 "initialized"
              << std::endl;
    return false;
  }

  try {
    return GenerateSignature(self_private_key_, message, signature);
  } catch (const std::exception& e) {
    std::cerr << "KeyManager::SignMessage failed: " << e.what() << std::endl;
    return false;
  }
}

// 피어 인증서를 검증합니다.
//
// Args:
//   peer_public_key: 피어 공개키
//   certificate_data: 인증서 데이터
//
// Returns:
//   검증 성공 여부
bool CryptoKeyManager::ValidatePeerCertificate(
    EVP_PKEY*& peer_public_key,
    const std::vector<uint8_t>& certificate_data) noexcept {
  X509* peer_certificate = nullptr;

  try {
    // peer certificate 읽기
    peer_certificate = ReadCertificateFromMemory(certificate_data);

    // peer certificate 검증
    if (!VerifyCertificate(peer_certificate, ca_public_key_)) {
      std::cerr << "KeyManager::ValidatePeerCertificate failed: peer "
                   "certificate is not valid"
                << std::endl;
      ClearCertificate(peer_certificate);
      return false;
    }

    // peer certificate 에서 public key 추출
    peer_public_key = ExtractPubKeyFromX509(peer_certificate);
  } catch (const std::exception& e) {
    std::cerr << "KeyManager::ValidatePeerCertificate failed: " << e.what()
              << std::endl;

    ClearCertificate(peer_certificate);

    return false;
  }

  return true;
}

// 피어 서명 검증
//
// Args:
//   peer_public_key: 피어 공개키
//   message: 원본 메시지
//   signature: 검증할 서명
//
// Returns:
//   검증 성공 여부
bool CryptoKeyManager::VerifyPeerSignature(
    const EVP_PKEY* peer_public_key, const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& signature) noexcept {
  if (peer_public_key == nullptr) {
    std::cerr << "KeyManager::VerifyPeerSignature failed: peer_public_key is "
                 "not initialized"
              << std::endl;
    return false;
  }

  try {
    return VerifySignature(peer_public_key, message, signature);
  } catch (const std::exception& e) {
    std::cerr << "KeyManager::VerifyPeerSignature failed: " << e.what()
              << std::endl;
    return false;
  }
}

// 공유 키 생성
//
// Args:
//   peer_ephemeral_public_key: 피어의 임시 공개키
//
// Returns:
//   키 생성 성공 여부
bool CryptoKeyManager::GenerateKeys(
    const std::vector<uint8_t>& peer_ephemeral_public_key) {
  // vector -> EVP_PKEY* 변환
  peer_ephemeral_public_key_ = PEMToEVP_PKEY(peer_ephemeral_public_key);

  if (peer_ephemeral_public_key_ == nullptr) {
    std::cerr << "KeyManager::GenerateKeys failed: peer_ephemeral_public_key_ "
                 "is not initialized"
              << std::endl;
    return false;
  }

  // ECDH 키 생성
  std::vector<uint8_t> shared_key =
      GenerateECDH(self_ephemeral_private_key_, peer_ephemeral_public_key_);
  if (shared_key.empty()) {
    std::cerr
        << "KeyManager::GenerateKeys failed: failed to generate shared key"
        << std::endl;
    return false;
  }

  // Early secret 생성
  std::vector<uint8_t> early_secret = DeriveEarlySecret(shared_key);
  if (early_secret.empty()) {
    std::cerr
        << "KeyManager::GenerateKeys failed: failed to derive early secret"
        << std::endl;
    return false;
  }

  // traffic key 생성
  std::vector<uint8_t> client_traffic_key;
  std::vector<uint8_t> server_traffic_key;
  if (!DeriveTrafficKeys(early_secret, client_traffic_key,
                         server_traffic_key)) {
    std::cerr
        << "KeyManager::GenerateKeys failed: failed to derive traffic keys"
        << std::endl;
    return false;
  }
  client_traffic_key_ = client_traffic_key;
  server_traffic_key_ = server_traffic_key;

  // IV key 생성
  client_iv_key_ = GenerateIV(client_traffic_key);
  if (client_iv_key_.empty()) {
    std::cerr
        << "KeyManager::GenerateKeys failed: failed to generate client iv key"
        << std::endl;
    return false;
  }
  server_iv_key_ = GenerateIV(server_traffic_key);
  if (server_iv_key_.empty()) {
    std::cerr
        << "KeyManager::GenerateKeys failed: failed to generate server iv key"
        << std::endl;
    return false;
  }

  return true;
}

// 암호화에 사용될 traffic key 반환
//
// Returns:
//   traffic key
std::vector<uint8_t>& CryptoKeyManager::GetEncryptKey() {
  return is_client_ ? client_traffic_key_ : server_traffic_key_;
}

// 복호화에 사용될 traffic key 반환
//
// Returns:
//   traffic key
std::vector<uint8_t>& CryptoKeyManager::GetDecryptKey() {
  return is_client_ ? server_traffic_key_ : client_traffic_key_;
}

// 다음 클라이언트 패킷 시퀀스 번호 반환
//
// Returns:
//   시퀀스 번호
uint64_t CryptoKeyManager::GetNextClientPacketSequenceNumber() {
  uint64_t current = client_packet_sequence_number_.fetch_add(1);
  if (current >= kPacketSequenceNumberMax) {  // 7바이트 최대값 도달 시
    client_packet_sequence_number_.store(1);  // 1로 리셋
    return 1;
  }
  return current + 1;
}

// 다음 서버 패킷 시퀀스 번호 반환
//
// Returns:
//   시퀀스 번호
uint64_t CryptoKeyManager::GetNextServerPacketSequenceNumber() {
  uint64_t current = server_packet_sequence_number_.fetch_add(1);
  if (current >= kPacketSequenceNumberMax) {  // 7바이트 최대값 도달 시
    server_packet_sequence_number_.store(1);  // 1로 리셋
    return 1;
  }
  return current + 1;
}

// IV 시퀀스 번호 선택
//
// Args:
//   iv_key: IV 키
//   seq_num: 시퀀스 번호
//   for_write: 쓰기 여부
//
// Returns:
//   선택된 IV 키와 시퀀스 번호
void CryptoKeyManager::SelectIVSequenceNumber(std::vector<uint8_t>& iv_key,
                                              uint64_t& seq_num,
                                              bool for_write) {
  if ((for_write && is_client_) || (!for_write && !is_client_)) {
    // CASE: client, write
    // CASE: server, read
    iv_key = client_iv_key_;
    seq_num = GetNextClientPacketSequenceNumber();
  } else {
    // CASE: client, read
    // CASE: server, write
    iv_key = server_iv_key_;
    seq_num = GetNextServerPacketSequenceNumber();
  }
}

// nonce를 생성합니다.
//
// Args:
//   for_write: 쓰기(send용) 여부. true이면 쓰기, false이면 읽기
//
// Returns:
//   생성된 nonce
std::vector<uint8_t> CryptoKeyManager::GenerateNonce(bool for_write) {
  std::vector<uint8_t> iv_key;
  uint64_t seq_num;
  SelectIVSequenceNumber(iv_key, seq_num, for_write);

  // 시퀀스 번호를 바이트 배열로 변환 (최상위 바이트부터)
  uint8_t seq_bytes[7];  // 7바이트만 사용
  for (int i = 0; i < 7; i++) {
    seq_bytes[i] = (seq_num >> ((6 - i) * 8)) & 0xFF;
  }

  // IV와 시퀀스 번호를 1:1로 XOR
  size_t iv_size = iv_key.size();
  std::vector<uint8_t> nonce(iv_size);
  for (size_t i = 0; i < iv_size; ++i) {
    nonce[i] = iv_key[i] ^ seq_bytes[i];
  }

  std::cout << "seq_num: " << seq_num << std::endl;
  std::cout << "nonce: ";
  for (const auto& byte : nonce) {
    std::cout << std::hex << static_cast<int>(byte) << " ";
  }
  std::cout << std::dec << std::endl;

  return nonce;
}

// 모든 리소스 해제
void CryptoKeyManager::ClearAll() noexcept {
  ClearKey(ca_public_key_);
  ClearKey(self_private_key_);
  ClearEphemeral();
}

// 임시 키 리소스 해제
void CryptoKeyManager::ClearEphemeral() noexcept {
  ClearKey(self_ephemeral_private_key_);
  ClearKey(self_ephemeral_public_key_);
  ClearKey(peer_ephemeral_public_key_);
}
