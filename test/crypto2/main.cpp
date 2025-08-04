#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <fstream>
#include <iostream>
#include <iomanip>
#include <vector>

#include "crypto_key_manager.hpp"
#include "openssl_utils.hpp"

class OpenSSLInitializer {
 public:
  OpenSSLInitializer() noexcept {
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
  }

  ~OpenSSLInitializer() noexcept {
    EVP_cleanup();
    ERR_free_strings();
  }
};

void SenderAuth(CryptoKeyManager& node,
                std::vector<uint8_t>& signature,
                std::vector<uint8_t>& ephemeral_public_key,
                std::vector<uint8_t>& version,
                std::vector<uint8_t>& utc_time) {
  const std::string ca_certificate_file = "key_file/rootCA.crt";
  const std::string node_1_pri_file = "key_file/node_1_pri.pem";

  node.Init(node_1_pri_file, ca_certificate_file, true);

  // TODO: TCP 연결

  node.StartSession();

  node.GenerateAuthFields(signature, ephemeral_public_key, version, utc_time);
}

void ReceiverAuth(CryptoKeyManager& node, 
                  std::vector<uint8_t>& signature,
                  std::vector<uint8_t>& ephemeral_public_key,
                  std::vector<uint8_t>& version,
                  std::vector<uint8_t>& utc_time) {
  const std::string ca_certificate_file = "key_file/rootCA.crt";
  const std::string node_2_pri_file = "key_file/node_2_pri.pem";

  node.Init(node_2_pri_file, ca_certificate_file, false);

  // TODO: TCP 연결

  node.StartSession();

  node.GenerateAuthFields(signature, ephemeral_public_key, version, utc_time);
}

bool AuthVerify(CryptoKeyManager& node, 
                std::vector<uint8_t>& peer_certificate,
                std::vector<uint8_t>& signature,
                std::vector<uint8_t>& peer_ephemeral_public_key,
                std::vector<uint8_t>& version,
                std::vector<uint8_t>& utc_time) {
  return node.VerifyAuthFields(peer_certificate, signature, peer_ephemeral_public_key,
                        version, utc_time);
}


int main() {
  try {
    // OpenSSL 초기화 (스코프를 벗어나면 자동으로 정리됨)
    OpenSSLInitializer openssl;

    // client측 초기화
    CryptoKeyManager node_client;
    std::vector<uint8_t> client_signature;
    std::vector<uint8_t> client_ephemeral_public_key;
    std::vector<uint8_t> client_version;
    std::vector<uint8_t> client_utc_time;
    SenderAuth(node_client, client_signature, client_ephemeral_public_key,
               client_version, client_utc_time);

    // server측 초기화
    CryptoKeyManager node_server;
    std::vector<uint8_t> server_signature;
    std::vector<uint8_t> server_ephemeral_public_key;
    std::vector<uint8_t> server_version;
    std::vector<uint8_t> server_utc_time;
    ReceiverAuth(node_server, server_signature, server_ephemeral_public_key,
                 server_version, server_utc_time);

    // TODO: 인증서, 서명, 임시 공개키, version, utc_time 를 조합해서 메시지 보내기 & 받기
    std::vector<uint8_t> client_certificate = ReadFile("key_file/node_1.crt");
    std::vector<uint8_t> server_certificate = ReadFile("key_file/node_2.crt");

    // server측에서 작업
    // client에서 보낸 인증서, 서명, 임시 공개키, version, utc_time 검증
    if (!AuthVerify(node_server, client_certificate, client_signature,
                    client_ephemeral_public_key, client_version,
                    client_utc_time)) {
      std::cerr << "AuthVerify failed" << std::endl;
      return 1;
    }

    // client측에서 작업
    // server에서 보낸 인증서, 서명, 임시 공개키, version, utc_time 검증
    if (!AuthVerify(node_client, server_certificate, server_signature,
                    server_ephemeral_public_key, server_version,
                    server_utc_time)) {
      std::cerr << "AuthVerify failed" << std::endl;
      return 1;
    }

    for (int i = 0; i < 3; i++) {
      // client측에서 작업
      const std::string message = "hello lsy   12345678901234567890";
      std::vector<uint8_t> cipher_message;
      std::vector<uint8_t> tag;
      std::vector<uint8_t> message_vec(message.begin(), message.end());
      node_client.EncryptMessage(cipher_message, tag, message_vec);
      std::cout << "cipher_message: ";
      for (const auto& byte : cipher_message) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << " ";
      }
      std::cout << std::dec << std::endl;

      // TODO: tag, cipher_message 전송

      // server측에서 작업
      // client에서 보낸 tag, cipher_message 복호화
      std::vector<uint8_t> decrypted_message;
      node_server.DecryptMessage(decrypted_message, tag, cipher_message);

      std::string decrypted_message_str(decrypted_message.begin(),
                                        decrypted_message.end());
      std::cout << "decrypted_message: " << decrypted_message_str << std::endl;
      std::cout << "----------------------------------------------------------------" << std::endl;
    }
  } catch (const std::exception& e) {
    std::cerr << "예기치 않은 오류 발생: " << e.what() << std::endl;
    return 1;
  }

  return 0;
}

