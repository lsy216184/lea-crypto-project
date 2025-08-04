#pragma once

#include <openssl/evp.h>

#include <atomic>
#include <string>
#include <vector>

// 암호화 키 관리 클래스 - 인증서, 개인키, 공개키 관리 및 메시지 암호화/복호화
class CryptoKeyManager {
  static constexpr uint64_t kPacketSequenceNumberMax = 0xFFFFFFFFFFFFFF;  // 7바이트 최대값
  
 public:
  CryptoKeyManager() = default;
  ~CryptoKeyManager() noexcept;

  // 키 관리자를 초기화합니다.
  bool Init(const std::string& self_private_key_file,
            const std::string& ca_certificate_file,
            bool is_client = true) noexcept;

  // 세션을 시작하고 임시 키를 생성합니다.
  bool StartSession();

  // 세션을 종료하고 임시 키를 삭제합니다.
  void EndSession();

  // 인증 필드(서명, 임시 공개키, 버전, UTC 시간)를 생성합니다.
  bool GenerateAuthFields(std::vector<uint8_t>& signature,
                          std::vector<uint8_t>& ephemeral_public_key,
                          std::vector<uint8_t>& version,
                          std::vector<uint8_t>& utc_time);

  // 인증 필드를 검증합니다.
  bool VerifyAuthFields(const std::vector<uint8_t>& peer_certificate,
                        const std::vector<uint8_t>& signature,
                        const std::vector<uint8_t>& peer_ephemeral_public_key,
                        const std::vector<uint8_t>& version,
                        const std::vector<uint8_t>& utc_time) noexcept;

  // 메시지를 암호화합니다.
  bool EncryptMessage(std::vector<uint8_t>& cipher_message,
                      std::vector<uint8_t>& tag,
                      const std::vector<uint8_t>& message);

  // 메시지를 복호화합니다.
  bool DecryptMessage(std::vector<uint8_t>& message,
                      const std::vector<uint8_t>& tag,
                      const std::vector<uint8_t>& cipher_message);

 private:
  // 메시지에 서명합니다.
  bool SignMessage(std::vector<uint8_t>& signature,
                   const std::vector<uint8_t>& message) noexcept;

  // 리모트 인증서를 검증합니다.
  bool ValidatePeerCertificate(
      EVP_PKEY*& peer_public_key,
      const std::vector<uint8_t>& certificate_data) noexcept;

  // 리모트의 서명을 검증합니다.
  bool VerifyPeerSignature(const EVP_PKEY* peer_public_key,
                           const std::vector<uint8_t>& message,
                           const std::vector<uint8_t>& signature) noexcept;

  // 공유 키를 생성합니다.
  bool GenerateKeys(const std::vector<uint8_t>& peer_ephemeral_public_key);

  // 암호화에 사용될 traffic key를 반환합니다.
  std::vector<uint8_t>& GetEncryptKey();

  // 복호화에 사용될 traffic key를 반환합니다.
  std::vector<uint8_t>& GetDecryptKey();

  // 다음 클라이언트 패킷 시퀀스 번호를 반환합니다.
  uint64_t GetNextClientPacketSequenceNumber();

  // 다음 서버 패킷 시퀀스 번호를 반환합니다.
  uint64_t GetNextServerPacketSequenceNumber();

  // nonce를 생성합니다.
  std::vector<uint8_t> GenerateNonce(bool for_write);

  // IV 시퀀스 번호를 선택합니다.
  void SelectIVSequenceNumber(std::vector<uint8_t>& iv_key,
                              uint64_t& seq_num,
                              bool for_write);

  // 모든 리소스를 해제합니다.
  void ClearAll() noexcept;

  // 임시 키 리소스를 해제합니다.
  void ClearEphemeral() noexcept;

 private:
  bool is_client_ = true;  // 클라이언트 여부

  // 인증서용 키
  EVP_PKEY* self_private_key_ = nullptr;  // 개인키
  EVP_PKEY* ca_public_key_ = nullptr;     // CA 공개키

  // ephemeral key
  EVP_PKEY* self_ephemeral_private_key_ = nullptr;  // 임시 개인키
  EVP_PKEY* self_ephemeral_public_key_ = nullptr;   // 임시 공개키
  EVP_PKEY* peer_ephemeral_public_key_ = nullptr;   // 피어 임시 공개키

  // traffic key
  std::vector<uint8_t> client_traffic_key_;  // 클라이언트 트래픽 키
  std::vector<uint8_t> server_traffic_key_;  // 서버 트래픽 키

  // IV key
  std::vector<uint8_t> client_iv_key_;  // 클라이언트 IV 키
  std::vector<uint8_t> server_iv_key_;  // 서버 IV 키

  std::atomic<uint64_t> client_packet_sequence_number_{0};  // 클라이언트 패킷 시퀀스 번호
  std::atomic<uint64_t> server_packet_sequence_number_{0};  // 서버 패킷 시퀀스 번호  
};
