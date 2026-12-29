#define _USE_MATH_DEFINES
#include <iostream>
#include <vector>
#include <cmath>
#include <fstream>
#include <string>
#include <cstdint>

using namespace std;

// Bảng độ trễ CIRC của tác giả
const int delays[24] = {
    -24*(     3),   -24*( 1*4+2)+1,  8-24*( 2*4+3),  8-24*( 3*4+2)+1,
    16-24*( 4*4+3), 16-24*( 5*4+2)+1,  2-24*( 6*4+3),  2-24*( 7*4+2)+1,
    10-24*( 8*4+3), 10-24*( 9*4+2)+1, 18-24*(10*4+3), 18-24*(11*4+2)+1,
     4-24*(16*4+1),  4-24*(17*4  )+1, 12-24*(18*4+1), 12-24*(19*4  )+1,
    20-24*(20*4+1), 20-24*(21*4  )+1,  6-24*(22*4+1),  6-24*(23*4  )+1,
    14-24*(24*4+1), 14-24*(25*4  )+1, 22-24*(26*4+1), 22-24*(27*4  )+1
};

// Hàm render ảnh cho từng preset
void render_image(const vector<uint8_t>& logical_data, string out_name, double m_tr0, double m_dtr) {
    int img_size = 3000;
    vector<uint8_t> canvas(img_size * img_size, 0);

    double m_r0 = 24.5, rcd = 57.5, ir = 1500.0, cx = 1500.0, cy = 1500.0;
    double tr = m_tr0, r = m_r0;
    double dr = m_dtr * m_r0 / m_tr0;
    
    double c = 0;
    long long T = 0;
    int ic = 0;
    long long data_size = logical_data.size();

    // Vẽ từng pixel
    while (T < data_size) {
        int itr = int(tr);
        double ri = ir * r / rcd;

        for (int i = 0; i < itr; i++) {
            if (T >= data_size) break;

            uint8_t color = logical_data[T];
            if (color > 0) {
                double alpha = 2.0 * M_PI * i / itr;
                int xi = round(cx + ri * cos(alpha));
                int yi = round(cy + ri * sin(alpha));

                if (xi >= 0 && xi < img_size && yi >= 0 && yi < img_size) {
                    if (color > canvas[yi * img_size + xi]) {
                        canvas[yi * img_size + xi] = color;
                    }
                }
            }
            T++;
        }

        // Cập nhật padding của tác giả
        c += tr;
        ic += itr;
        while ((int)c > ic) {
            if (T >= data_size) break;
            T++;
            ic++;
        }
        tr += m_dtr;
        r += dr;
    }

    // Ghi file PGM và căn chỉnh độ tương phản cực đại để đọc chữ dễ nhất
    ofstream out(out_name, ios::binary);
    out << "P5\n" << img_size << " " << img_size << "\n255\n";
    for (int i = 0; i < img_size * img_size; i++) {
        uint8_t p = canvas[i];
        if (p > 0) {
            // Palette của tác giả nằm trong khoảng[16(0x10) -> 170(0xAA)]
            // Scale nó ra thang [0 -> 255]
            int val = (p - 16) * 255 / (170 - 16);
            if (val < 0) val = 0;
            if (val > 255) val = 255;
            p = (uint8_t)val;
        }
        out.put((char)p);
    }
    out.close();
    cout << "  -> Da luu: " << out_name << endl;
}

int main() {
    string filename = "flag.cdda";
    cout << "1. Doc file " << filename << " vao RAM..." << endl;
    
    ifstream file(filename, ios::binary | ios::ate);
    if (!file.is_open()) {
        cout << "Loi: Khong tim thay " << filename << endl;
        return 1;
    }
    
    streamsize data_size = file.tellg();
    file.seekg(0, ios::beg);

    vector<uint8_t> physical_data(data_size);
    file.read((char*)physical_data.data(), data_size);
    file.close();

    cout << "2. Giai ma De-interleaving bang cong thuc toan hoc..." << endl;
    
    // Đảo ngược mảng pinf
    vector<int> rev_pinf(24);
    for (int p = 0; p < 24; p++) {
        int i = (delays[p] % 24 + 24) % 24;
        rev_pinf[i] = p;
    }

    vector<uint8_t> logical_data(data_size, 0);
    long long total_blocks = data_size / 24;

    // Ánh xạ O(N) hoàn hảo: 
    // Từ block k trong file vật lý -> block B trong dữ liệu logic
    for (long long k = 0; k < total_blocks; k++) {
        for (int i = 0; i < 24; i++) {
            int p = rev_pinf[i];
            long long delta_blocks = (i - delays[p]) / 24;
            long long B = k + delta_blocks - 111; 
            
            if (B >= 0) {
                long long logical_index = B * 24 + p;
                if (logical_index < data_size) {
                    logical_data[logical_index] = physical_data[k * 24 + i];
                }
            }
        }
    }

    // Danh sach cac config chứa trong mã nguồn
    struct Preset { string name; double tr0; double dtr; };
    vector<Preset> presets = {
        {"default", 22951.52052, 1.3865961805},
        {"verbatim1", 22951.52, 1.3865961},
        {"verbatim2", 22951.07, 1.3865958},
        {"eproformance", 22936.085, 1.38314},
        {"tdk", 23000.145, 1.38659775}
    };

    cout << "3. Bat dau render. Vui long cho (khoang 15s)..." << endl;
    for (const auto& p : presets) {
        cout << "Dang thu preset: " << p.name << "..." << endl;
        render_image(logical_data, "flag_" + p.name + ".pgm", p.tr0, p.dtr);
    }

    cout << "Hoan thanh! 1 trong 5 file PGM chac chan chua Flag ro net!" << endl;
    return 0;
}