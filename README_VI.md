# ESP32-C3 AdBlock + Bloom filter — tài liệu dự án

> Bộ chặn quảng cáo mức DNS (kiểu Pi-hole) chạy trên vi điều khiển **ESP32-C3 giá ~2 USD,
> không có PSRAM**, được mở rộng thêm một **Bloom filter trong RAM làm tầng lọc nhanh**
> phía trước bảng băm trong flash.
>
> Mỗi mục bắt đầu bằng ý chính, các bảng số liệu có ghi rõ nguồn: **[đo]** là đo thực tế / mô phỏng bit-chính-xác,
> **[lý thuyết]** là tính theo công thức, **[ước tính]** / **[chưa đo]** là chưa kiểm chứng
> trên phần cứng.

**Mục lục**

1. [Phát biểu bài toán](#1-phát-biểu-bài-toán)
2. [Vì sao chọn ESP32-C3: ưu và nhược điểm](#2-vì-sao-chọn-esp32-c3-ưu-và-nhược-điểm)
3. [Kiến trúc gốc của project](#3-kiến-trúc-gốc-của-project)
4. [Phần mở rộng: Bloom filter tầng 1](#4-phần-mở-rộng-bloom-filter-tầng-1)
5. [Đánh giá hiệu năng phần mở rộng](#5-đánh-giá-hiệu-năng-phần-mở-rộng)
6. [Ưu và nhược điểm của phần mở rộng](#6-ưu-và-nhược-điểm-của-phần-mở-rộng)
7. [Các phương án đã cân nhắc và lý do loại](#7-các-phương-án-đã-cân-nhắc-và-lý-do-loại)
8. [Hướng dẫn build, chạy và đo](#8-hướng-dẫn-build-chạy-và-đo)
9. [Hướng phát triển](#9-hướng-phát-triển)
10. [Tài liệu tham khảo](#10-tài-liệu-tham-khảo)

---

## 1. Phát biểu bài toán

### 1.1 Bối cảnh

Hầu hết quảng cáo, tracker và mã độc trên web/app được tải từ một tập tên miền riêng
(`doubleclick.net`, `ads.example.com`, …). Trước khi tải bất cứ thứ gì, thiết bị phải hỏi
DNS để đổi tên miền ra địa chỉ IP. Nếu một máy chủ DNS trong mạng nhà **trả lời
`0.0.0.0` cho các tên miền quảng cáo** và chuyển tiếp các tên miền còn lại lên DNS
thật, thì mọi thiết bị dùng DNS đó (điện thoại, TV, máy tính, IoT) đều được chặn quảng
cáo mà **không cần cài gì** lên từng thiết bị. Đây là cách Pi-hole / AdGuard Home hoạt
động, gọi là **DNS sinkhole**.

```
Thiết bị ──DNS query "ads.example.com"──▶ [Bộ chặn]
                                             ├─ thuộc blocklist ──▶ trả 0.0.0.0 (chặn)
                                             └─ không thuộc     ──▶ hỏi DNS upstream (Quad9…),
                                                                    chuyển câu trả lời về
```

### 1.2 Phát biểu hình thức

- Cho tập **S** gồm **n** tên miền bị chặn (blocklist), n ≈ 10⁵ – 5·10⁵.
- Với mỗi truy vấn tên miền **q**, xác định **q hoặc một tên miền cha của q** có thuộc S
  hay không. Ví dụ `a.b.ads.com` bị chặn nếu `a.b.ads.com`, `b.ads.com` hoặc `ads.com`
  thuộc S (không xét riêng TLD như `com`).
- Trả lời phải **đúng**:
  - **Âm tính giả** (tên miền quảng cáo lọt qua) làm giảm chất lượng chặn.
  - **Dương tính giả** (tên miền sạch bị chặn) nghiêm trọng hơn: trang web/app hỏng, và
    vì kết quả là cố định nên **lỗi lặp lại mãi**.

### 1.3 Ràng buộc

| Ràng buộc | Giá trị trên ESP32-C3 |
|---|---|
| RAM | ~400 KB SRAM, chỉ ~320 KB cho ứng dụng, phải chia với WiFi/TCP/TLS |
| Bộ nhớ lưu trữ | 4 MB flash, phải chia cho 2 bản firmware (OTA) + blocklist |
| CPU | 1 nhân RISC-V 160 MHz |
| Độ trễ | Không được làm chậm DNS đáng kể (DNS là bước đầu của mọi kết nối) |
| Cập nhật | Blocklist thay đổi hằng tuần, phải cập nhật qua WiFi, không được làm "chết" thiết bị nếu file hỏng |

**Thách thức chính:** 132.522 tên miền dạng chuỗi chiếm ~2,5 MB nếu để trong RAM, gấp
gần 8 lần RAM của chip. Bài toán trở thành: **cấu trúc dữ liệu nào trả lời "thuộc S hay
không" nhanh, đúng, mà chỉ tốn vài chục KB RAM?**

---

## 2. Vì sao chọn ESP32-C3: ưu và nhược điểm

### 2.1 Ưu điểm

| Ưu điểm | Chi tiết |
|---|---|
| **Rẻ** | Board C3 SuperMini ~2 USD, rẻ hơn Raspberry Pi (Pi-hole) hàng chục lần |
| **Nhỏ, cắm thẳng vào router** | Cấp nguồn qua cổng USB của router, không cần nguồn hay hộp riêng |
| **Tiêu thụ điện thấp** | Vài trăm mW, chạy 24/7 không đáng kể |
| **WiFi tích hợp** | 802.11 b/g/n 2,4 GHz, đủ cho lưu lượng DNS (gói tin nhỏ) |
| **Đủ mạnh cho DNS** | RISC-V 160 MHz; phân tích gói DNS + băm + tra bảng chỉ tốn vài chục µs CPU |
| **OTA** | Cập nhật firmware và blocklist qua WiFi sau lần nạp USB đầu tiên |
| **Hệ sinh thái** | Arduino/ESP-IDF, PlatformIO, LittleFS, mDNS, HTTPS client có sẵn |

So sánh nhanh:

| | Raspberry Pi + Pi-hole | ESP32 + PSRAM (lưu chuỗi trong RAM) | **ESP32-C3 (project này)** |
|---|---|---|---|
| Giá | ~35–60 USD | ~8 USD | **~2 USD** |
| Số domain | Hàng triệu | ~466k với 8 MB PSRAM | ~130k–260k (giới hạn bởi flash) |
| RAM cho blocklist | Không đáng kể | Hầu hết PSRAM | **~20 KB (+64 KB Bloom)** |
| Điện | ~2–3 W | < 1 W | **< 1 W** |
| Tính năng | Đầy đủ (log, thống kê, DHCP…) | Cơ bản | Cơ bản + dashboard |

### 2.2 Nhược điểm

| Nhược điểm | Hệ quả / cách project xử lý |
|---|---|
| **Không có PSRAM**, RAM ~320 KB | Không thể giữ blocklist trong RAM → lưu **hash trong flash** |
| **Flash chỉ 4 MB** | Hai slot OTA (2 × 1,31 MB) chiếm phần lớn → blocklist chỉ có ~1,31 MB |
| **Cập nhật an toàn cần 2 bản** | Giữ list cũ trong khi tải list mới → mỗi list nên ≤ ~650 KB (~130k domain) |
| **1 nhân CPU, vòng lặp đồng bộ** | DNS forward chặn vòng lặp; các truy vấn dồn dập phải chờ |
| **Chỉ WiFi 2,4 GHz, anten PCB yếu** | Một số board C3 SuperMini lỗi anten → firmware giảm công suất phát (8,5 dBm) |
| **Không chạy được HTTPS server** | Dashboard dùng HTTP + Basic Auth + header chống CSRF (an toàn ở mức LAN) |
| **Chỉ trả lời DNS qua IPv4** | Nếu router quảng bá DNS IPv6, thiết bị có thể đi vòng qua bộ chặn |
| **Không có log truy vấn dài hạn** | Chỉ có bộ đếm theo client, không lưu lịch sử như Pi-hole |
| **Nguồn USB yếu gây sụt áp** | Phải dùng nguồn ổn định (sạc điện thoại / cổng USB router) |

---

## 3. Kiến trúc gốc của project

### 3.1 Tổng quan các khối

```
                         ┌──────────────────────── ESP32-C3 ─────────────────────────┐
 Client ──UDP:53──▶      │ DNS server ─▶ parse tên miền ─▶ isBlocked()                │
                         │                                   │                        │
                         │          chặn ◀──────────────────┤                        │
                         │   trả 0.0.0.0                     └─ không ─▶ forward ─────┼──▶ Upstream DNS
                         │                                                            │    (Quad9/router/…)
 Trình duyệt ──HTTP:80─▶ │ Web dashboard: thống kê, chặn client, domain tùy chỉnh,   │
                         │ upload blocklist, OTA firmware, cấu hình upstream          │
                         │ Auto-update: tải blocklist.bin định kỳ qua HTTPS ──────────┼──▶ GitHub Release
                         │ Captive portal: cấu hình WiFi lần đầu                      │
                         │ LittleFS: blocklist.bin, custom.txt, cấu hình              │
                         └────────────────────────────────────────────────────────────┘
```

| Khối | Vai trò | Vị trí trong code |
|---|---|---|
| DNS server | Nhận UDP:53, tách tên miền, trả lời chặn hoặc forward | `src/main.cpp` (vòng lặp DNS) |
| Bộ tra cứu | FNV-1a 40 bit + chỉ mục + đọc bucket trong flash + cache | `fnv40`, `inFlash`, `isBlockedHash`, `isBlocked` |
| Danh sách tùy chỉnh | ≤ 200 domain người dùng tự thêm, lưu `custom.txt` | `inCustom`, `loadCustom` |
| Web dashboard | Thống kê, chặn client, OTA, cấu hình | `handleStats`, `page.h` |
| Cập nhật blocklist | Upload hoặc tải định kỳ, kiểm tra trước khi thay | `beginBlocklistSwap`, `validBlocklistFile`, `commitNewBlocklist` |
| Công cụ build | Tải các hosts/AdGuard list, chuẩn hóa, băm, sort | `tools/build_blocklist.py` |

### 3.2 Ý tưởng cốt lõi: hash 40 bit đã sort, nằm trong flash

Thay vì lưu chuỗi, mỗi tên miền được băm bằng **FNV-1a 64 bit rồi cắt còn 40 bit (5
byte)**. Tất cả hash được **sort tăng dần** và ghi thành `blocklist.bin`.

| | Lưu chuỗi trong RAM | **Hash 40 bit trong flash** |
|---|---|---|
| 132.522 domain | ~2,5 MB RAM | **662.610 B flash (0,63 MB)** [đo] |
| RAM dùng | Gần hết | **~20 KB chỉ mục** |
| Chính xác | Tuyệt đối | Gần tuyệt đối (xem trùng hash bên dưới) |

**Tại sao 40 bit?** Theo bài toán ngày sinh (birthday bound), số cặp trùng hash kỳ vọng
≈ n² / 2⁴¹:

| n | Số cặp trùng kỳ vọng [lý thuyết] | Thực tế |
|---|---|---|
| 132.522 | ~0,008 | **0** [đo, list ngày 2026-12-01] |
| 537.000 | ~0,13 → khoảng 1 | 1 (theo README gốc) |

Xác suất một tên miền sạch bất kỳ trùng hash với blocklist ≈ n / 2⁴⁰ ≈ **1,2·10⁻⁷**.
32 bit sẽ tiết kiệm 20% flash nhưng gây ~7 cặp trùng ở 250k; 64 bit tốn thêm 3 byte/domain
mà không cần thiết.

**Danh sách hash được sort ở đâu?** FNV-1a là hàm băm nên không "sort" được; thứ được sắp
xếp là **danh sách giá trị hash** trong `blocklist.bin`, làm một lần trên máy build:

- `tools/build_blocklist.py` (dòng 113–118): băm từng domain, `sorted(set(...))` vừa sắp tăng
  dần vừa bỏ trùng, rồi ghi mỗi hash thành 5 byte little-endian.
- Firmware dựa vào thứ tự này để chặt nhị phân (`buildFlashIndex`, `inFlash`), và
  `validBlocklistFile()` **từ chối mọi file không tăng dần nghiêm ngặt**.
- Đã kiểm tra file ngày 2026-12-01: 132.522 phần tử, tăng dần nghiêm ngặt, từ `0x48d40a`
  đến `0xffffb25674` [đo].
- Thứ tự là theo **giá trị hash**, không theo bảng chữ cái của tên miền. Vì hash FNV phân bố
  gần đều trên 0 … 2⁴⁰, 4096 mẫu cách đều chia file thành các bucket đều nhau (~32 hash).
- Bloom filter tầng 1 (mục 4) **không cần** thứ tự này; nó chỉ phục vụ tầng 2.

### 3.3 Thuật toán tra cứu gốc

```
isBlocked("a.b.ads.com"):
  với mỗi hậu tố p ∈ {"a.b.ads.com", "b.ads.com", "ads.com"}:       // không xét "com"
      h = FNV40(p)
      nếu h ∈ custom list           → CHẶN
      nếu cache[h & 255] khớp h     → dùng kết quả cache
      nếu inFlash(h)                → CHẶN
  → CHO QUA

inFlash(h):
  1. Binary search trên chỉ mục RAM: 4096 mẫu hash cách đều trong file (20 KB)
     → biết h nằm trong bucket thứ seg (~32 hash/bucket với 132k domain)
  2. ĐỌC FLASH 1 LẦN: đọc nguyên bucket đó (≤ 256 hash × 5 B = 1.280 B)
  3. Quét tuyến tính bucket để so khớp
```

| Bước | Chi phí |
|---|---|
| Binary search chỉ mục | log₂ 4096 = 12 phép so sánh trong RAM |
| Đọc flash | **1 lần đọc LittleFS** (seek + read ≤ 1.280 B) |
| Quét bucket | ≤ 256 phép so sánh, thực tế ~32 |
| Cache | 256 slot, direct-mapped, chỉ lưu kết quả của flash |

### 3.4 Ngân sách bộ nhớ (ESP32-C3)

**Flash 4 MB** (`partitions.csv`):

| Phân vùng | Kích thước | Dùng cho |
|---|---|---|
| nvs + otadata | 28 KB | Cấu hình WiFi, trạng thái OTA |
| app0 | 1,31 MB | Firmware đang chạy (~1,24 MB) |
| app1 | 1,31 MB | Firmware mới khi OTA |
| LittleFS | 1,31 MB | `blocklist.bin` (+ `blocklist.new` khi cập nhật) và các file cấu hình |

**RAM tĩnh của bộ tra cứu gốc:**

| Thành phần | Kích thước |
|---|---|
| Chỉ mục `blIndex` (4096 × 5 B) | 20.480 B |
| Cache (256 × 7 B) | 1.792 B |
| Bộ đệm bucket `rangeBuf` | 1.280 B |
| **Tổng** | **~23 KB** |

Toàn bộ firmware dùng ~78 KB RAM tĩnh trên 320 KB.

### 3.5 Cập nhật blocklist an toàn

1. File mới được ghi vào `/blocklist.new`.
2. Nếu đủ chỗ cho cả 2 bản, list cũ **vẫn hoạt động** trong lúc tải.
3. File mới được kiểm tra: kích thước là bội số của 5, đủ số byte đã báo, và **các hash tăng
   dần nghiêm ngặt** (loại được trang lỗi HTML, file của fork khác, file hỏng).
4. Hợp lệ thì đổi tên thành `blocklist.bin` và dựng lại chỉ mục; không hợp lệ thì xóa,
   giữ list cũ.

GitHub Actions dựng lại list mặc định **mỗi thứ Hai** và đăng tại một URL cố định, thiết
bị tự tải theo chu kỳ (mặc định 24 giờ).

---

## 4. Phần mở rộng: Bloom filter tầng 1

### 4.1 Động cơ

Trong kiến trúc gốc, **mọi lần tra không trúng cache đều phải đọc flash**, kể cả khi tên
miền sạch. Mà phần lớn truy vấn DNS trong mạng nhà là tên miền sạch. Bloom filter có tính
chất phù hợp đúng chỗ này:

- Trả lời **"chắc chắn không có"** hoặc **"có thể có"**.
- **Không bao giờ có âm tính giả** → không bao giờ để lọt tên miền quảng cáo.
- Rất nhỏ: vài bit mỗi phần tử, đặt vừa trong RAM.

Ý tưởng giống cách LevelDB / RocksDB / HBase dùng Bloom: **Bloom trong RAM quyết định có
cần đọc bộ nhớ chậm hay không**. Dương tính giả của Bloom chỉ tốn thêm một lần đọc flash,
không làm sai kết quả, vì tầng 2 (bảng hash) vẫn kiểm tra chính xác.

### 4.2 Kiến trúc hai tầng

```
           tên miền q
               │  FNV-1a → h (40 bit)          (giữ nguyên như bản gốc)
               ▼
      ┌─────────────────┐  có
      │ custom list     │─────────────────────────────────────────▶ CHẶN
      └────────┬────────┘
               ▼
      ┌─────────────────┐  trúng
      │ cache 256 slot  │─────────────────────────────────────────▶ kết quả cache
      └────────┬────────┘
               ▼
      ┌─────────────────────────────┐  "chắc chắn không"
      │ TẦNG 1: Bloom filter (RAM)  │──────────────────────────────▶ CHO QUA
      │ 64 KiB, k = 3               │   (~85% tên miền sạch dừng ở đây,
      └────────┬────────────────────┘    KHÔNG đọc flash)
               │ "có thể có"
               ▼
      ┌─────────────────────────────┐  có
      │ TẦNG 2: bảng hash 40 bit    │──────────────────────────────▶ CHẶN
      │ (flash, chính xác, 1 lần    │  không (Bloom báo nhầm)
      │  đọc)                       │──────────────────────────────▶ CHO QUA
      └─────────────────────────────┘
               (kết quả tầng 2 được ghi vào cache)
```

Hai điểm thiết kế quan trọng:

1. **Bloom đứng sau cache**, và cache chỉ lưu kết quả của tầng 2. Cache vì thế chỉ chứa
   các tên miền Bloom không loại được, dùng 256 slot hiệu quả hơn.
2. **Khóa của Bloom là chính hash 40 bit** đã có trong `blocklist.bin`, nên Bloom được
   **dựng ngay trên ESP32** từ file. Không đổi định dạng file, không đổi server, hai tầng
   luôn đồng bộ.

### 4.3 Hàm băm của Bloom

Từ hash 40 bit `h`, tạo hai giá trị 32 bit độc lập bằng **splitmix64**, rồi dùng
**double hashing** (Kirsch–Mitzenmacher) để sinh k vị trí bit:

```
g   = splitmix64(h XOR 0x9e3779b97f4a7c15)
a   = g mod 2³²
b   = (g >> 32) OR 1              // lẻ, để các vị trí không lặp chu kỳ ngắn
bitᵢ = (a + i·b) mod m,   i = 0 … k−1      (m là lũy thừa của 2 → dùng AND)
```

- splitmix64 trộn lại các bit, bù cho tính phân tán (avalanche) hơi yếu của FNV-1a.
- Double hashing cho kết quả FP tương đương k hàm băm độc lập mà chỉ tốn 1 lần băm.
- Kết quả mô phỏng khớp lý thuyết đến 0,1% (mục 5), xác nhận hàm băm đủ tốt.

**Vì sao không dùng thẳng h mà phải qua splitmix64:**

1. **Không đủ bit:** 3 vị trí × 19 bit = 57 bit, trong khi h chỉ có 40 bit.
2. **Phân tán:** splitmix64 làm mỗi bit ra phụ thuộc mọi bit vào (avalanche ≈ 0,5, mục 5.4b).
3. **Độc lập với tầng 2:** tầng 2 chia bucket theo giá trị h; seed + bước trộn tách hai cách
   dùng này để hai tầng không tương quan.
4. **b lẻ:** m là lũy thừa của 2, nên b lẻ bảo đảm k vị trí luôn khác nhau.

**Vì sao XOR với `0x9e3779b97f4a7c15` trước khi trộn:**

- **Tránh điểm bất động:** mọi bước của splitmix64 đều biến 0 thành 0, nên không có seed thì
  h = 0 cho g = 0, a = 0, b = 1 (vị trí 0, 1, 2 cố định). XOR với hằng số loại bỏ điều này.
- **Tách miền (domain separation):** Bloom dùng `mix64(h ⊕ C)`, không phải `mix64(h)`. Nếu
  sau này chỗ khác (cache, tầng 2) cũng dùng `mix64` thì đổi C là có họ hàm băm độc lập.
- **Đổi seed khi cần:** nếu gặp list xấu cho Bloom, đổi C là có bộ vị trí bit mới mà không
  phải đổi `blocklist.bin`.
- **Giữ song ánh:** XOR với hằng số khả nghịch, không sinh thêm va chạm.

Hằng số `0x9e3779b97f4a7c15` = ⌊2⁶⁴ / φ⌋ với φ = (1 + √5)/2 là tỉ lệ vàng [đã kiểm tra].
Đây là "golden gamma" của chính splitmix64 (bản gốc cộng nó vào trạng thái trước khi trộn),
cùng họ với Fibonacci hashing của Knuth và `0x9e3779b9` trong `boost::hash_combine`. Các bit
của nó trộn lẫn (38/64 bit là 1, không có chuỗi lặp dài), và là một "nothing-up-my-sleeve
number": ai cũng tính lại được, không ai nghi ngờ nó được chọn để cài cửa sau. Về toán, mọi
hằng số khác 0 có bit đủ trộn lẫn đều dùng được; chọn hằng số này vì nó chuẩn và khớp với
splitmix64.

**Ví dụ thật** (list ngày 2026-12-01, m = 2¹⁹, k = 3) [đo]:

*Dựng Bloom — `doubleclick.net` (có trong blocklist):*

| Bước | Giá trị |
|---|---|
| FNV-1a 40 bit (đã có sẵn trong file) | h = `0xcd127775cd` |
| splitmix64(h ⊕ seed) | g = `0x7219764f26a7df72` |
| Tách đôi | a = `0x26a7df72`, b = `0x7219764f` |
| 3 vị trí bit | **515.954**, **87.489**, **183.312** |
| Bật bit | byte 64.494 bit 2; byte 10.936 bit 1; byte 22.914 bit 0 |

*Tra cứu — `github.com` (không có trong blocklist):*

| Bước | Giá trị |
|---|---|
| FNV-1a 40 bit (tính lúc truy vấn) | h = `0xdbc7755d59` |
| 3 vị trí bit | 148.397, 60.498, 496.887 |
| Giá trị trong Bloom | **0, 0, 0** |
| Kết luận | "Chắc chắn không có" → trả lời ngay, **không đọc flash** |

Tra lại `doubleclick.net` thì cả 3 bit đều là 1 → "có thể có" → tầng 2 xác nhận → chặn.

Mỗi domain chỉ băm FNV-1a **một lần**; cùng giá trị h đi qua Bloom rồi (nếu cần) xuống bảng
hash.

### 4.4 Chọn tham số m và k

Công thức chuẩn của Bloom filter:

- Tỉ lệ dương tính giả: **p = (1 − e^(−k·n/m))^k**
- k tối ưu: **k = (m/n) · ln 2**
- m cần cho p mục tiêu: **m = −n · ln p / (ln 2)²**

| Tham số | Giá trị | Lý do |
|---|---|---|
| **m** | **2¹⁹ bit = 64 KiB** | Vừa RAM trống của C3; lũy thừa 2 để thay phép chia bằng AND |
| **k** | **Tự tính lúc chạy**: round((m/n)·ln 2), giới hạn 1..8 | Tối ưu theo đúng số domain của list đang dùng. List 132.522 domain → **k = 3** |
| **n** | Số hash trong `blocklist.bin` | Đọc từ kích thước file |

Vì Bloom chỉ là tầng lọc (FP không làm sai kết quả), không cần p nhỏ như khi dùng Bloom
một mình (10⁻⁶ → 29 bit/domain). Ở đây **~4 bit/domain** là đủ để loại ~85% lần đọc flash.

### 4.5 Dựng Bloom trên thiết bị

`buildBloom()` chạy mỗi khi mở blocklist (khởi động, upload, tải tự động):

1. Cấp phát 64 KiB trên heap (một lần duy nhất); thất bại thì tắt Bloom.
2. Tính k theo n.
3. Đọc tuần tự `blocklist.bin` theo khối 256 hash, bật k bit cho mỗi hash.
4. **Nếu đọc thiếu bất kỳ hash nào → tắt Bloom** (`bloomK = 0`). Một hash thiếu trong
   Bloom sẽ là âm tính giả (quảng cáo lọt qua); tắt Bloom thì mọi truy vấn đi thẳng xuống
   tầng 2, vẫn đúng.
5. In ra serial: `[bloom] 524288 bits, k=3, 132522 domains, built in X ms`.

### 4.6 Các thay đổi trong code

| File | Thay đổi |
|---|---|
| `src/bloom.h`, `src/bloom.cpp` | Bloom filter: `BLOOM_BITS`, `BLOOM_MAX_K`, `bloomBegin`, `bloomAdd`, `bloomMayContain`, `bloomDisable`, `bloomK` (splitmix64 + double hashing) |
| `src/main.cpp` | `buildBloom()` dựng Bloom từ `blocklist.bin`; `isBlockedHash()` tra Bloom trước flash; bộ đếm và trường `bloom` trong `/stats` |
| `src/bench.h`, `src/bench.cpp` | Chỉ biên dịch với `-DBENCH`: histogram số chu kỳ CPU, endpoint `/bench.json`, `/bench/run`, `/bench/reset`, `/field.json` |
| `platformio.ini` | ESP8266: `-DBLOOM_BITS=0` (không đủ RAM, Bloom tắt); thêm env `c3_bench` và `c3_bench_nobloom` |
| `tools/bloom_sim.py` | Mô phỏng bit-chính-xác Bloom của firmware để đo FP/âm tính giả offline |
| `tools/bloom_uniformity.py` | Kiểm định thống kê phân bố đều / độc lập của các vị trí bit (mục 5.4b) |
| `tools/bloom_analysis.py` | Quét k, m, n trên list thật + Tranco, so với số đo trên thiết bị |
| `tools/make_bench_datasets.py` | Tạo `blocked.txt` / `clean.txt` (có seed) cho `bench_device.py` |
| `tools/bench_device.py`, `bench_report.py`, `bench_figures.py` | Đo trên board qua `/bench/run`, tổng hợp CSV, vẽ biểu đồ SVG |
| `tools/field_pull.py`, `field_report.py` | Thử nghiệm thực tế: kéo `/field.json` hằng ngày và thống kê theo giờ |

Cấu hình qua `build_flags`:

```ini
-DBLOOM_BITS=524288     ; 2^19 bit = 64 KiB (mặc định ESP32/C3). 0 = tắt Bloom
-DBLOOM_MAX_K=8         ; giới hạn trên của k
```

Bộ đếm trong `/stats` (phục vụ đo đạc):

```json
"bloom": { "bits": 524288, "k": 3, "neg": 1234, "flash": 210, "fp": 25 }
```

| Trường | Ý nghĩa |
|---|---|
| `neg` | Số lần Bloom trả lời "chắc chắn không" → không đọc flash |
| `flash` | Số lần phải tra tầng 2 (đọc flash) |
| `fp` | Trong số đó, số lần tầng 2 trả lời "không" (Bloom báo nhầm) |

Tỉ lệ lần đọc flash tránh được ≈ `neg / (neg + flash)`. Các bộ đếm reset mỗi khi dựng lại
blocklist.

---

## 5. Đánh giá hiệu năng phần mở rộng

### 5.1 Phương pháp

- **Dữ liệu:** list mặc định (StevenBlack base + Hagezi Light) dựng ngày **2026-12-01**:
  **132.522 domain**, 662.610 B, 0 cặp trùng hash.
- **Mô phỏng:** `tools/bloom_sim.py` cài lại **đúng từng bit** thuật toán của firmware
  (splitmix64, double hashing với tràn số 32 bit, k tự động). Âm tính giả được kiểm bằng
  cách tra lại toàn bộ 132.522 hash; FP được đo bằng 200.000 hash ngẫu nhiên không thuộc
  list. Hash FNV-1a phân bố gần đều, nên hash ngẫu nhiên là mô hình hợp lệ cho tên miền
  sạch.
- **Chưa đo trên phần cứng:** độ trễ tra cứu, thời gian dựng Bloom, heap còn trống. Cách đo
  ở mục 5.6.

### 5.2 Kết quả chính [đo — mô phỏng]

| Chỉ số | Giá trị |
|---|---|
| n | 132.522 |
| m | 524.288 bit (64 KiB) |
| m/n | 3,96 bit/domain |
| k (tự động) | 3 |
| Tỉ lệ bit được bật | 53,2% |
| **Âm tính giả** | **0** |
| **FP đo được** | **15,03%** (lý thuyết 15,02%) |
| **Lần đọc flash tránh được** | **85,0%** số lần tra tên miền sạch (không trúng cache) |

### 5.3 Ảnh hưởng của k (m = 64 KiB cố định) [đo]

| k | FP đo | FP lý thuyết |
|---|---|---|
| 1 | 22,31% | 22,34% |
| 2 | 15,68% | 15,75% |
| **3 (tự động)** | **14,83%** | **15,02%** |
| 4 | 16,47% | 16,38% |
| 5 | 18,98% | 19,01% |
| 6 | 22,56% | 22,61% |
| 7 | 27,04% | 27,04% |
| 8 | 32,28% | 32,11% |

Nhận xét: FP nhỏ nhất ở k = 3, đúng với k tối ưu = 3,96 × ln 2 ≈ 2,74. Đường cong khá phẳng
quanh điểm tối ưu (k = 2 hay 3 chênh nhau < 1%), nhưng tăng nhanh khi k quá lớn vì mảng bit
bị lấp đầy.

### 5.4 Ảnh hưởng của m (k tự động) [đo]

| m | RAM | bit/domain | k | FP đo | FP lý thuyết | Đọc flash tránh được |
|---|---|---|---|---|---|---|
| 2¹⁶ | 8 KiB | 0,49 | 1 | 86,96% | 86,76% | 13% |
| 2¹⁷ | 16 KiB | 0,99 | 1 | 63,67% | 63,62% | 36% |
| 2¹⁸ | 32 KiB | 1,98 | 1 | 40,03% | 39,68% | 60% |
| **2¹⁹** | **64 KiB** | **3,96** | **3** | **14,89%** | **15,02%** | **85%** |
| 2²⁰ | 128 KiB | 7,91 | 5 | 2,20% | 2,26% | 98% |
| 2²¹ | 256 KiB | 15,82 | 8 | 0,05% | 0,06% | ~100% |

Nhận xét:
- **64 KiB là điểm cân bằng** cho C3: từ 32 → 64 KiB tránh thêm 25 điểm % lần đọc flash;
  từ 64 → 128 KiB chỉ thêm 13 điểm % nhưng gấp đôi RAM, ăn vào heap mà HTTPS/WiFi cần.
- Với list lớn hơn (n tăng), m/n giảm → FP tăng; ví dụ 200k domain ở 64 KiB → FP ~28% [mô phỏng].

### 5.4b Chứng minh phân bố đều của các vị trí bit

**Phần chứng minh được bằng toán:**

1. **splitmix64 là song ánh trên 64 bit.** Mỗi bước `x ^= x >> s` khả nghịch, phép nhân
   với hằng số lẻ khả nghịch mod 2⁶⁴. Vì vậy hai hash FNV khác nhau luôn cho hai giá trị g
   khác nhau: bước trộn không sinh thêm va chạm.
2. **k vị trí của một khóa luôn khác nhau.** Giả sử a + i·b ≡ a + j·b (mod 2¹⁹), suy ra
   (i − j)·b ≡ 0. Vì b lẻ nên khả nghịch mod 2¹⁹, do đó i ≡ j. Với k = 3 < 2¹⁹ thì 3 vị trí
   luôn phân biệt.
3. **Double hashing không làm tăng FP.** Kirsch–Mitzenmacher (2006) chứng minh nếu a, b
   phân bố đều thì FP tiệm cận bằng k hàm băm độc lập.
4. **Giới hạn:** với một hàm băm cố định, công khai thì không thể chứng minh "đều với mọi
   đầu vào". Luôn tồn tại tập khóa xấu cố tình chọn. Hậu quả tệ nhất chỉ là FP của Bloom
   tăng (mất hiệu năng), **không bao giờ** gây âm tính giả hay sai kết quả, vì tầng 2 kiểm
   tra chính xác.

**Phần kiểm định thống kê** trên list thật (`tools/bloom_uniformity.py`, n = 132.522,
397.566 lần bật bit) [đo]. p-value > 0,01 nghĩa là không có bằng chứng phân bố lệch.

| Kiểm định | Kết quả | Kết luận |
|---|---|---|
| χ² mọi vị trí trên 1024 vùng | χ² = 1022,4 / df 1023, **p = 0,50** | Đều |
| χ² riêng p₀, p₁, p₂ | p = 0,89 / 0,77 / 0,74 | Mỗi hàm băm đều |
| χ² độc lập (p₀, p₁), lưới 32×32 | **p = 0,23** | Không tương quan |
| Số lần trúng mỗi bit so với Poisson(λ = 0,758) | χ² = 2,0 / df 4 (ngưỡng 5%: 9,49) | Khớp mô hình lý thuyết |
| Tỉ lệ bit được bật | 53,18% (lý thuyết 53,15%) | Khớp |
| k vị trí phân biệt cho mọi khóa | Đúng với cả 132.522 khóa | Khớp chứng minh (2) |
| Avalanche của splitmix64 (40 × 64 cặp bit) | Xác suất lật trung bình 0,5001; lệch lớn nhất 0,0126 | Trong mức nhiễu (~0,014 cho cực đại của 2.560 ô) |

**Bằng chứng tổng hợp:** công thức FP p = (1 − e^(−kn/m))^k chỉ đúng khi các vị trí đều và
độc lập. FP đo được khớp lý thuyết ở mọi k và m (mục 5.3, 5.4), sai lệch ≤ 0,4 điểm %.

**Ghi chú trung thực:** bản đối chứng dùng thẳng bit của FNV-40 (không qua splitmix64)
cũng qua các kiểm định trên với list này. FNV-1a vốn đã phân tán khá tốt trên tên miền.
splitmix64 là **biên an toàn**: tạo đủ 64 bit cho 3 × 19 = 57 bit vị trí (h chỉ có 40 bit)
và tách Bloom khỏi cách tầng 2 dùng giá trị h, phòng các list có cấu trúc xấu hơn.

### 5.5 Độ trễ và tài nguyên

| Chỉ số | Không Bloom | Có Bloom | Nguồn |
|---|---|---|---|
| RAM tĩnh bộ tra cứu | ~23 KB | ~23 KB + **64 KiB heap** | [đo — từ code] |
| Tên miền sạch, không trúng cache | 12 so sánh RAM + **1 lần đọc LittleFS** | **85%**: chỉ splitmix64 + 3 lần đọc RAM; 15%: như cũ + Bloom | [đo — mô phỏng] |
| Chi phí tra Bloom | — | Vài µs | [ước tính] |
| Tên miền bị chặn | 1 lần đọc LittleFS | 1 lần đọc LittleFS + vài µs | [ước tính] |
| Độ trễ người dùng cảm nhận | Chủ yếu do WiFi (vài ms) và upstream (10–50 ms) | Gần như không đổi | [ước tính] |
| Thời gian dựng Bloom khi khởi động / cập nhật | — | Đọc tuần tự ~650 KB + 400k phép bật bit | [chưa đo] |
| Kết quả chặn | Chính xác | **Giống hệt** (tầng 2 quyết định) | [đo — 0 âm tính giả] |

**Kết luận đánh giá:** Bloom tầng 1 không làm thay đổi kết quả chặn, loại bỏ ~85% lần đọc
flash cho tên miền sạch, đổi lại 64 KiB RAM. Lợi ích là **giảm tải cho chip và flash**,
tăng khả năng chịu truy vấn dồn dập; **độ trễ người dùng nhìn thấy hầu như không đổi** vì bị
chi phối bởi mạng.

### 5.6 Cách đo trên phần cứng

| Cần đo | Cách đo |
|---|---|
| Thời gian dựng Bloom | Đọc dòng `[bloom] ... built in X ms` trên serial, hoặc `bloom_build_ms` trong `/bench.json` |
| Heap còn trống | Trường `heap` trong `/stats`; so sánh env `c3_bench` và `c3_bench_nobloom` |
| Tỉ lệ đọc flash tránh được thực tế | `neg / (neg + flash)` từ `/stats` sau một ngày dùng |
| FP thực tế | `fp / flash` (chỉ tính trên các lần không trúng cache) |
| Độ trễ tra cứu | Build `-DBENCH`: histogram theo từng đường tra (cache / Bloom loại / đọc flash) trong `/bench.json`; tra tổng hợp bằng `/bench/run?mode=neg\|pos` (`tools/bench_device.py`) |
| Độ trễ DNS đầu-cuối | `series.dns_blocked` / `dns_allowed` trong `/bench.json`, hoặc `dig` / `dnsperf` so sánh hai bản firmware |

---

## 6. Ưu và nhược điểm của phần mở rộng

### 6.1 Ưu điểm

| Ưu điểm | Giải thích |
|---|---|
| **Không đổi kết quả chặn** | Bloom không có âm tính giả; FP chỉ tốn thêm 1 lần đọc flash, tầng 2 vẫn quyết định chính xác |
| **Giảm ~85% lần đọc flash** cho tên miền sạch | Bớt tải chip, bớt truy cập LittleFS |
| **Không đổi định dạng file, không đổi server** | Bloom dựng trên thiết bị từ `blocklist.bin`; tương thích mọi file cũ và URL cập nhật hiện có |
| **Luôn đồng bộ hai tầng** | Cùng một file sinh ra cả chỉ mục, Bloom và bảng tra |
| **Tự thích nghi** | k tính lại theo n mỗi lần nạp list |
| **An toàn khi lỗi** | Cấp phát thất bại hoặc đọc thiếu → tắt Bloom, quay về hành vi gốc |
| **Cache hiệu quả hơn** | Cache chỉ còn chứa các tên miền Bloom không loại được |
| **Đo được** | Bộ đếm `neg/flash/fp` trên `/stats` + `bloom_sim.py` tái lập được |
| **Tắt được** | `-DBLOOM_BITS=0` để so sánh A/B |

### 6.2 Nhược điểm

| Nhược điểm | Mức độ / cách giảm nhẹ |
|---|---|
| **Tốn 64 KiB RAM** (~20% RAM ứng dụng) | Đáng kể trên C3; cần kiểm tra heap còn đủ cho HTTPS. Giảm `BLOOM_BITS` xuống 2¹⁸ nếu thiếu |
| **Không chạy được trên ESP8266** | Chỉ có 80 KB RAM → Bloom tắt trên bản ESP8266 |
| **Không giảm dung lượng flash** | Bloom thêm vào, không thay thế bảng hash; số domain tối đa không đổi |
| **Lợi ích độ trễ khó thấy** | Độ trễ chủ yếu do mạng; lợi ích nằm ở tải chip |
| **Thời gian khởi động / cập nhật dài hơn** | Thêm một lượt đọc toàn bộ file; vòng lặp DNS tạm dừng trong lúc dựng |
| **FP tăng khi list lớn hơn** | m cố định → n tăng thì FP tăng (200k domain → ~28%), lợi ích giảm dần |
| **Tên miền bị chặn chậm hơn một chút** | Thêm vài µs cho bước Bloom (không đáng kể) |
| **Không xóa phần tử được** | Không ảnh hưởng: mỗi lần đổi list đều dựng lại Bloom từ đầu |
| **Chưa kiểm chứng trên phần cứng** | Đã build logic và mô phỏng; cần chạy trên board để xác nhận heap và thời gian |

---

## 7. Các phương án đã cân nhắc và lý do loại

Phần này hữu ích cho phần hỏi đáp khi thuyết trình.

### 7.1 Bloom filter thay hẳn bảng hash (Bloom là blocklist duy nhất)

Khi Bloom tự quyết định chặn, FP = chặn nhầm trang sạch, nên cần p ≈ 10⁻⁶:

| p | bit/domain | m (n = 112k) | k | Ghi chú |
|---|---|---|---|---|
| 10⁻⁶ | 28,8 | ~395 KB | 20 | 20 lần đọc ngẫu nhiên / lần tra |
| 10⁻⁷ | 33,5 | ~461 KB | 23 | |

Loại vì: quá lớn để đặt trong RAM; đặt trong flash thì mỗi lần tra đọc 20+ vị trí; Bloom
phải dựng trên server bằng hàm băm khớp tuyệt đối với firmware; FP cố định không sửa được.
Chỉ tiết kiệm 16–28% flash so với bảng hash.

### 7.2 Các biến thể Bloom / filter hiện đại (cùng FP ≈ 10⁻⁶, 512 KiB)

| Filter | bit/domain | n tối đa | Đọc / lần tra | Nhận xét |
|---|---|---|---|---|
| Bloom cổ điển | 28,7 | 146k | 20 | |
| Blocked Bloom 512 bit | 38,5 | 109k | 1 | Đọc 1 lần nhưng tốn chỗ |
| Split-block Bloom (Parquet) | 64,7 | 65k | 1 | Thiết kế cho FP ~1% |
| Cuckoo filter | ~24,2 | 173k | 2 | Hỗ trợ xóa — không cần ở đây |
| Xor filter | 24,6 | 170k | 3 | |
| Binary fuse (3-wise) | ~22,5 | ~186k | 3 | Tốt nhất nếu cần tiết kiệm flash |
| Ribbon filter | ~20,3 | ~206k | 1 | Gần tối ưu nhưng dựng phức tạp |

### 7.3 Binary fuse filter: đặt ở đâu?

Binary fuse là **cấu trúc lưu trữ**, không phải hàm băm: nó **không thay được FNV-1a**, mà
vẫn cần FNV-40 (hoặc hàm băm khác) để biến domain thành khóa. Có hai vị trí có thể đặt nó
(n = 132.522) [lý thuyết]:

**a) Thay bảng hash ở tầng 2 (flash):**

| | Bảng hash đã sort (hiện tại) | Binary fuse, fingerprint 20 bit |
|---|---|---|
| Dung lượng | 662.610 B | **~373 KB (−44%)** |
| Số domain tối đa (giữ được 2 bản khi cập nhật) | ~130k | **~230k** |
| Đọc flash / lần tra | **1** (~160 B) | 3 (mỗi lần ~3 B, ở 3 chỗ khác nhau) |
| Tốc độ qua LittleFS | **Nhanh hơn** | Chậm hơn (3 lần seek + read) |
| Tốc độ qua mmap | Tương đương | Tương đương |
| FP chung (sau Bloom 15%) | ~1,2·10⁻⁷ | 15% × 2⁻²⁰ ≈ **1,4·10⁻⁷** |
| Nơi dựng | Server sort | Server (thuật toán dựng cần vài MB RAM) |
| Bloom tầng 1 | Dựng được trên ESP | **Server phải dựng và gửi kèm** (file fuse không chứa danh sách hash) |
| Đổi định dạng file | Không | Có (header + CRC) |

→ Đáng làm nếu mục tiêu là **chứa nhiều domain hơn**; không làm tra nhanh hơn.

**b) Thay Bloom ở tầng 1 (RAM):** cùng ~64 KiB, fingerprint 3 bit (~3,4 bit/domain, ~56 KB)
cho FP 12,5% thay vì 15% → tránh 87,5% thay vì 85% lần đọc flash. Lợi rất ít, không dựng được
trên ESP, và đề tài yêu cầu Bloom → loại.

Kết luận: giữ bảng hash gốc ở tầng 2 vì đơn giản, chính xác và nhanh nhất; binary fuse là
hướng tăng dung lượng (mục 9).

### 7.4 Dựng Bloom trên server rồi đẩy xuống

Chỉ tiết kiệm thời gian dựng lúc khởi động; đổi lại phải viết lại hàm băm khớp tuyệt đối ở
Python, thêm file/header, và rủi ro lệch đồng bộ gây âm tính giả không báo lỗi. Loại.

### 7.5 Tăng tốc hoặc thay FNV-1a

Thời gian mỗi lần tra (ước tính, chưa đo trên board): FNV-1a cho 2–4 hậu tố ~1–4 µs; Bloom
~1–2 µs; một lần đọc bucket qua LittleFS lớn hơn nhiều; WiFi + upstream vài ms đến 50 ms.
**Hàm băm không phải nút thắt.**

| Cách | Tăng tốc | Giữ tương thích file? | Đánh giá |
|---|---|---|---|
| **A. Rút gọn phép nhân FNV-40** | Có (ước tính ~30–40% số lệnh của vòng băm) | **Có — hash giống hệt** | **Nên làm** |
| B. Băm từ phải sang trái, tính mọi hậu tố trong một lượt | Số byte băm giảm 2–4 lần | Không | Phải đổi server + version file |
| C. Thay bằng xxHash32 / Murmur3 | Không rõ | Không | Hash 32 bit không đủ 40 bit, phải băm 2 lần |
| D. Phần cứng (CRC, SHA) | Không | Không | C3 không có lệnh CRC; SHA tốn công khởi tạo hơn chuỗi ngắn |

**Cách A — tối ưu không đổi kết quả.** Firmware chỉ giữ 40 bit thấp của FNV-1a 64 bit. 40
bit thấp của một tích chỉ phụ thuộc 40 bit thấp của hai thừa số, và
`0x100000001b3 mod 2⁴⁰ = 0x1b3`. Do đó:

```cpp
// cũ: nhân 64×64 bit — trên RV32 tốn ~4 lệnh nhân mỗi byte
h ^= c; h *= 0x100000001b3ULL;            // cuối cùng: h & MASK40
// mới: nhân với hằng số 9 bit, chỉ giữ 40 bit — kết quả giống hệt
h ^= c; h = (h * 0x1b3u) & MASK40;        // khởi tạo: 0xcbf29ce484222325 & MASK40
```

Đã kiểm chứng: **0 khác biệt trên 300.000 domain ngẫu nhiên** [đo]. Chưa cài vào firmware;
mức giảm số lệnh là ước tính (chưa xem được mã máy RISC-V).

Thay FNV-1a bằng hàm khác (B, C) phá tương thích mọi `blocklist.bin` đã phát hành mà chỉ
lợi 1–3 µs → loại.

### 7.6 Nén bảng hash (Golomb-Rice) — để dành cho hướng phát triển

Lưu khoảng cách giữa các hash đã sort thay vì giá trị đầy đủ: ~23 bit/domain thay vì 40,
vẫn chính xác, vẫn 1 lần đọc. Giải quyết bài toán **dung lượng** (không phải tốc độ) — xem
mục 9.

---

## 8. Hướng dẫn build, chạy và đo

```bash
# 0. (nếu PlatformIO báo "No module named 'urllib3'")
~/.platformio/penv/Scripts/pip install urllib3

# 1. Cấu hình bí mật
cp src/secrets.example.h src/secrets.h     # rồi sửa WEB_PASS / OTA_PASS

# 2. Dựng blocklist
python tools/build_blocklist.py data/blocklist.bin

# 3. Mô phỏng Bloom trên đúng file đó (không cần board)
python tools/bloom_sim.py data/blocklist.bin --sweep
python tools/bloom_sim.py data/blocklist.bin --bits 262144     # thử 32 KiB
python tools/bloom_sim.py --random 200000                      # thử list lớn hơn

# 4. Build và nạp
pio run -e c3 -t upload
pio run -e c3 -t uploadfs
pio device monitor            # xem dòng [bloom] ... built in X ms

# 5. Kiểm tra
dig @<ip> doubleclick.net     # → 0.0.0.0
dig @<ip> github.com          # → IP thật
curl http://c3adblock.local/stats.json   # xem trường "bloom"

# 6. Đo A/B trên board (bản -DBENCH, có và không có Bloom)
python tools/make_bench_datasets.py results/datasets   # cần sb_hosts.txt, hz_light.txt, tranco.zip
pio run -e c3_bench_nobloom -t upload
python tools/bench_device.py --host <ip> --label A_nobloom all --domains results/datasets/clean.txt
pio run -e c3_bench -t upload
python tools/bench_device.py --host <ip> --label B_bloom   all --domains results/datasets/clean.txt
python tools/bench_device.py --host <ip> --label B_bloom   allpos   # phải ra bloom_fn = flash_fn = 0
python tools/bench_report.py --md
```

Bản `-DBENCH` chỉ dùng để đo: nó thêm các endpoint `/bench/*` và `/field.json`. Bản phát
hành dùng env `c3` mặc định.

---

## 9. Hướng phát triển

| Hướng | Lợi ích |
|---|---|
| Allowlist (danh sách cho phép) kiểm tra trước Bloom | Cứu các tên miền bị chặn nhầm |
| Tối ưu FNV-40 không đổi kết quả (mục 7.5, cách A) | Ít lệnh hơn cho mỗi lần băm, không phải sửa server/file |
| Nén tầng 2 bằng Golomb-Rice | ~1,7× số domain trên cùng flash, vẫn chính xác |
| Thay tầng 2 bằng binary fuse (mục 7.3) | ~1,75× số domain, FP chung gần như không đổi |
| Đặt blocklist trong phân vùng raw + `esp_partition_mmap()` | Đọc flash qua cache, nhanh hơn LittleFS |
| Đổi bảng phân vùng (bỏ OTA firmware) | ~2× dung lượng blocklist |
| Bloom kích thước thích ứng theo heap còn trống | Tự giảm m trên board thiếu RAM |
| DNS answer cache + forward không chặn | Giảm độ trễ thật mà người dùng cảm nhận |

---

## 10. Tài liệu tham khảo

1. B. H. Bloom, "Space/Time Trade-offs in Hash Coding with Allowable Errors",
   *Communications of the ACM*, 13(7), 1970.
2. A. Kirsch, M. Mitzenmacher, "Less Hashing, Same Performance: Building a Better Bloom
   Filter", *ESA 2006* — cơ sở của double hashing.
3. F. Putze, P. Sanders, J. Singler, "Cache-, Hash- and Space-Efficient Bloom Filters",
   *WEA 2007* — blocked Bloom filter.
4. T. M. Graf, D. Lemire, "Binary Fuse Filters: Fast and Smaller Than Xor Filters",
   *ACM JEA*, 2022.
5. G. L. Steele, D. Lea, C. H. Flood, "Fast Splittable Pseudorandom Number Generators",
   *OOPSLA 2014* — splitmix64.
6. G. Fowler, L. C. Noll, K.-P. Vo — hàm băm FNV (Fowler–Noll–Vo).
7. Project gốc: README.md của repository này; ý tưởng "trả 0.0.0.0" từ
   s60sc/ESP32_AdBlocker.
