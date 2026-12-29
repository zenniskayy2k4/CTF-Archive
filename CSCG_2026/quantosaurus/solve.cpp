#include "rawr/rawr_1024.hpp"
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <openssl/evp.h>
#include <cstring>
#include <bitset>

using zq = rawr_field::zq_t;

// Chuyển hex string thành bytes
std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = (uint8_t) strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

// Giải mã AES-GCM
bool aes_gcm_decrypt(const std::vector<uint8_t>& cipher, const std::array<uint8_t, 32>& key, std::string& plain) {
    if (cipher.size() < 12 + 16) return false;
    std::vector<uint8_t> iv(cipher.begin(), cipher.begin() + 12);
    std::vector<uint8_t> tag(cipher.end() - 16, cipher.end());
    std::vector<uint8_t> ct(cipher.begin() + 12, cipher.end() - 16);
    
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    
    if (1 != EVP_DecryptInit(ctx, EVP_aes_256_gcm(), key.data(), iv.data())) {
        EVP_CIPHER_CTX_free(ctx); return false;
    }
    
    std::vector<uint8_t> out(ct.size());
    int out_len = 0;
    if (1 != EVP_DecryptUpdate(ctx, out.data(), &out_len, ct.data(), ct.size())) {
        EVP_CIPHER_CTX_free(ctx); return false;
    }
    
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag.data());
    int final_len = 0;
    int ret = EVP_DecryptFinal(ctx, out.data() + out_len, &final_len);
    EVP_CIPHER_CTX_free(ctx);
    
    if (ret > 0) {
        plain = std::string((char*)out.data(), out_len + final_len);
        return true;
    }
    return false;
}

// Tính khoảng cách Hamming (Số bit khác nhau)
int hamming_distance(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    int dist = 0;
    for(size_t i=0; i<a.size(); i++) {
        dist += std::bitset<8>(a[i] ^ b[i]).count();
    }
    return dist;
}

int main() {
    std::cout << "[*] Dang doc transcript.txt...\n";
    std::ifstream file("transcript.txt");
    std::string line;
    std::vector<std::string> eks, cts, rawrs;
    std::map<std::string, int> ek_counts;
    
    while (std::getline(file, line)) {
        size_t ek_pos = line.find("ek: ");
        if (ek_pos != std::string::npos) {
            std::string ek = line.substr(ek_pos + 4);
            eks.push_back(ek);
            ek_counts[ek]++;
        } else if (line.find("ct: ") != std::string::npos) {
            size_t ct_pos = line.find("ct: ") + 4;
            size_t comma_pos = line.find(", rawr: ");
            cts.push_back(line.substr(ct_pos, comma_pos - ct_pos));
            rawrs.push_back(line.substr(comma_pos + 8));
        }
    }
    
    int fault_idx = -1;
    std::string fault_ek_str;
    for(size_t i = 0; i < eks.size(); i++) {
        if(ek_counts[eks[i]] == 1) { // ek doc nhat
            fault_idx = i;
            fault_ek_str = eks[i];
            break;
        }
    }
    
    if(fault_idx == -1) {
        std::cout << "[-] Khong tim thay ek bi loi.\n";
        return 1;
    }
    
    std::vector<uint8_t> fault_ek = hex_to_bytes(fault_ek_str);
    std::vector<uint8_t> fault_rho(fault_ek.end() - 32, fault_ek.end());
    
    std::string normal_ek_str;
    int normal_idx = -1;
    
    // Tìm ek binh thuong co cung nhiem sigma nhung rho lech 1 bit
    for(auto const&[ek_str, count] : ek_counts) {
        if(count > 1) {
            std::vector<uint8_t> ek_bytes = hex_to_bytes(ek_str);
            std::vector<uint8_t> ek_rho(ek_bytes.end() - 32, ek_bytes.end());
            if(hamming_distance(fault_rho, ek_rho) == 1) {
                normal_ek_str = ek_str;
                break;
            }
        }
    }
    
    for(size_t i = 0; i < eks.size(); i++) {
        if(eks[i] == normal_ek_str) { normal_idx = i; break; }
    }
    
    std::cout << "[+] Tim thay ek loi tai index " << fault_idx << " va ek binh thuong tai " << normal_idx << "\n";
    std::cout << "[*] Khoi tao cuoc tan cong toan hoc LWE (Gaussian Elimination over Z_3329)...\n";
    
    std::vector<uint8_t> normal_ek = hex_to_bytes(normal_ek_str);
    std::array<uint8_t, 32> rho_fault, rho_normal;
    std::copy(fault_ek.end() - 32, fault_ek.end(), rho_fault.begin());
    std::copy(normal_ek.end() - 32, normal_ek.end(), rho_normal.begin());
    
    std::array<zq, 16 * 256> A_fault{}, A_normal{};
    rawr_utils::generate_matrix<4, false>(A_fault, rho_fault);
    rawr_utils::generate_matrix<4, false>(A_normal, rho_normal);
    
    std::array<zq, 4 * 256> t_fault{}, t_normal{};
    std::span<const uint8_t, 4*12*32> fault_t_encoded(fault_ek.data(), 4*12*32);
    std::span<const uint8_t, 4*12*32> normal_t_encoded(normal_ek.data(), 4*12*32);
    
    rawr_utils::poly_vec_decode<4, 12>(fault_t_encoded, t_fault);
    rawr_utils::poly_vec_decode<4, 12>(normal_t_encoded, t_normal);
    
    std::array<zq, 4 * 256> s_recovered{};
    
    // Giai he phuong trinh qua 128 NTT Slots
    for(size_t i = 0; i < 128; i++) {
        zq M[8][9];
        zq zeta = rawr_ntt::POLY_MUL_ZETA_EXP[i];
        
        for(int r=0; r<4; r++) {
            for(int c=0; c<4; c++) {
                size_t off = (r * 4 + c) * 256;
                zq a = A_normal[off + 2*i] - A_fault[off + 2*i];
                zq b = A_normal[off + 2*i + 1] - A_fault[off + 2*i + 1];
                
                // Block 2x2 tuong duong cho phep nhan da thuc NTT bac 1
                M[2*r][2*c] = a;
                M[2*r][2*c+1] = b * zeta;
                M[2*r+1][2*c] = b;
                M[2*r+1][2*c+1] = a;
            }
            zq a_T = t_normal[r*256 + 2*i] - t_fault[r*256 + 2*i];
            zq b_T = t_normal[r*256 + 2*i + 1] - t_fault[r*256 + 2*i + 1];
            M[2*r][8] = a_T;
            M[2*r+1][8] = b_T;
        }
        
        // Gaussian elimination
        for(int p=0; p<8; p++) {
            int pivot = p;
            while(pivot < 8 && M[pivot][p].raw() == 0) pivot++;
            if(pivot == 8) break; // Bo qua neu ma tran suy bien (cuc ky hiem)
            if(pivot != p) {
                for(int j=0; j<=8; j++) std::swap(M[p][j], M[pivot][j]);
            }
            if(M[p][p].raw() != 0) {
                zq inv = M[p][p].inv();
                for(int j=p; j<=8; j++) M[p][j] = M[p][j] * inv;
                
                for(int row=0; row<8; row++) {
                    if(row != p) {
                        zq factor = M[row][p];
                        for(int j=p; j<=8; j++) M[row][j] = M[row][j] - factor * M[p][j];
                    }
                }
            }
        }
        for(int c=0; c<4; c++) {
            s_recovered[c*256 + 2*i] = M[2*c][8];
            s_recovered[c*256 + 2*i + 1] = M[2*c+1][8];
        }
    }
    
    std::cout << "[+] Da phuc hoi duoc Secret Key (s) cua Quantosaurus!\n";
    
    // Tao lai Secret Key tieu chuan cua ML-KEM
    std::array<uint8_t, 4*12*32> pke_sk_bytes;
    rawr_utils::poly_vec_encode<4, 12>(s_recovered, pke_sk_bytes);
    
    std::array<uint8_t, rawr_1024::SKEY_BYTE_LEN> seckey{};
    std::copy(pke_sk_bytes.begin(), pke_sk_bytes.end(), seckey.begin());
    std::copy(normal_ek.begin(), normal_ek.end(), seckey.begin() + pke_sk_bytes.size());
    
    sha3_256::sha3_256_t hasher{};
    hasher.absorb(normal_ek);
    hasher.finalize();
    std::array<uint8_t, 32> H_pk;
    hasher.digest(H_pk);
    std::copy(H_pk.begin(), H_pk.end(), seckey.begin() + pke_sk_bytes.size() + normal_ek.size());
    
    std::vector<uint8_t> normal_ct = hex_to_bytes(cts[normal_idx]);
    std::vector<uint8_t> normal_rawr = hex_to_bytes(rawrs[normal_idx]);
    std::array<uint8_t, rawr_1024::CIPHER_TEXT_BYTE_LEN> ct_arr;
    std::copy(normal_ct.begin(), normal_ct.end(), ct_arr.begin());
    
    std::array<uint8_t, 32> shared_secret{};
    // Su dung Secret Key de Decapsulate lay Khoa AES
    rawr_1024::decapsulate(seckey, ct_arr, shared_secret);
    
    std::string plain;
    if(aes_gcm_decrypt(normal_rawr, shared_secret, plain)) {
        std::cout << "\n==================================================\n";
        std::cout << "    [+] BINGO!!! FOUND FLAG:\n";
        std::cout << "    " << plain << "\n";
        std::cout << "==================================================\n\n";
    } else {
        std::cout << "[-] Giai ma that bai.\n";
    }
    
    return 0;
}