# Báo cáo: Entropy và hướng nén tối ưu cho dữ liệu ứng dụng mạng

> Toàn bộ số liệu dưới đây do `python -m netentropy ...` sinh ra trong repo này (xem `results/`).
> Dữ liệu là **tổng hợp** (sự kiện analytics giả lập, pcap tạo bằng scapy) để tái lập được; hãy chạy lại trên capture Wireshark thật của bạn trước khi ra quyết định kiến trúc (xem mục 6).

## 1. Phương pháp

| Đại lượng | Ý nghĩa | Hàm |
|---|---|---|
| H0 | entropy Shannon theo phân phối byte (bit/byte, 0–8) | `entropy.shannon_entropy` |
| H1 | entropy có điều kiện H(Xᵢ \| Xᵢ₋₁) – đo cấu trúc bậc 1 | `entropy.conditional_entropy_order1` |
| entropy cục bộ | H0 trên cửa sổ trượt 256 B – thấy đoạn nào "ngẫu nhiên" | `entropy.sliding_entropy` |
| tỉ lệ nén | `bytes_nén / bytes_gốc`; `bits_per_byte = 8 × tỉ lệ` | `compressors.benchmark` |

Codec: gzip (mức 1/6/9), zlib, raw-deflate, Brotli (q1–q11), zstd (1–19), bz2, lzma. Mọi kết quả đã kiểm tra round-trip (`roundtrip_ok` trong CSV, test tự động).

**Cảnh báo ước lượng.** H0 và H1 là ước lượng "plug-in" nên **thiên thấp** khi mẫu nhỏ: một gói ngẫu nhiên 1400 B chỉ cho H0 ≈ 7,87 (không phải 8,0), và luồng ngẫu nhiên 40 KB cho H1 ≈ 6,75 vì có 65 536 ngữ cảnh. Vì vậy: phân loại bằng H0 (ngưỡng ≈ 7,5 cho gói lớn), còn H1 chỉ dùng để *so sánh* các mẫu lớn.

## 2. Entropy không phải là giới hạn nén

Với 1000 sự kiện (JSON compact, 214 921 B): H0 = 4,92 và H1 = 2,97 bit/byte, nhưng Brotli-q11 đạt **1,53 bit/byte** (40 994 B). Lý do: LZ77/từ điển bắt được lặp ở khoảng cách xa (tên khóa, giá trị enum dạng chuỗi) mà H0/H1 không thấy. Ngược lại Protobuf có H0 = 7,20 – "trông cao" – nhưng vẫn nén được xuống còn 61–66 % kích thước gốc với gzip/Brotli.
**Kết luận:** dùng entropy để *chẩn đoán* (đã nén/mã hóa chưa? có cấu trúc không?), còn quyết định chọn codec phải dựa trên đo thực.

## 3. Dữ liệu có cấu trúc: JSON vs Protobuf (1000 sự kiện, mỗi sự kiện có UUID ngẫu nhiên)

Kích thước (byte):

| Định dạng | Thô | H0 | gzip-6 | Brotli-q11 | zstd-3 | zstd-19 | lzma-6 |
|---|--:|--:|--:|--:|--:|--:|--:|
| JSON pretty | 297 921 | 4,52 | 51 600 | 41 722 | 56 043 | 43 426 | 43 260 |
| JSON compact | 214 921 | 4,92 | 48 852 | 40 994 | 55 501 | 42 696 | 41 800 |
| NDJSON | 214 919 | 4,95 | 48 850 | 40 992 | 55 492 | 42 693 | 41 808 |
| Protobuf (double lat/lon) | 71 042 | 7,20 | 46 951 | 43 324 | 48 368 | 44 101 | 43 492 |
| Protobuf (lat/lon số nguyên) | 63 005 | 7,02 | 40 769 | 37 481 | 41 722 | 38 973 | 37 604 |
| Protobuf columnar | 55 313 | 7,22 | 38 410 | 35 042 | 39 630 | 36 889 | 34 680 |

Phát hiện chính:

1. **Nén "xóa" gần hết khác biệt định dạng ở mức ngây thơ.** Protobuf thô nhỏ hơn JSON compact 3,0×, nhưng sau gzip-6 chỉ nhỏ hơn 3,9 %, và sau Brotli-q11 lại **lớn hơn 5,7 %** (43 324 vs 40 994). Chuyển sang Protobuf *chỉ vì kích thước* sẽ không đáng nếu đã bật Brotli/gzip.
2. **Nguyên nhân là kiểu trường, không phải Protobuf.** Trường `lat/lon` lưu dạng `double` (8 B, phần định trị gần như nhiễu) làm LZ77 vô hiệu. Lưu dưới dạng số nguyên ×10⁵ (zigzag varint) cùng thông tin → gzip-6 giảm 13,2 % (46 951 → 40 769), Brotli-q11 giảm 13,5 % (43 324 → 37 481), và Protobuf lúc này nhỏ hơn JSON ở mọi codec (gzip-6: −16,5 %; Brotli-q11: −8,6 %). **Quy tắc: định dạng nhị phân chỉ thắng khi các trường có độ chính xác/miền giá trị được chọn sát dữ liệu.**
3. **Bố cục cột (columnar) + nén mạnh nhất.** Gom từng trường và delta-encode `ts` cho gzip-6 38 410 B (−21,4 % so với JSON compact, −18,2 % so với Protobuf theo hàng) và Brotli-q11 35 042 B (−14,5 % so với JSON compact). Đây là hướng tối ưu cho tải lô/streaming có thể gom (log, telemetry).
4. **Định dạng JSON ít quan trọng sau nén.** Bỏ khoảng trắng giảm 27,9 % khi thô nhưng chỉ 5,3 % sau gzip-6 (51 600 → 48 852). NDJSON ≈ JSON compact.
5. **Trần entropy của dữ liệu.** 1000 UUID ngẫu nhiên = 16 000 B không nén được. Thay bằng ID tuần tự (`results/structured_intid/`), JSON compact + Brotli-q11 giảm 47 % (40 994 → 21 717). Trước khi tối ưu codec, hãy kiểm tra có trường ngẫu nhiên nào có thể bỏ/rút gọn (ID, timestamp độ chính xác ms, token) không – đây là đòn bẩy lớn nhất.
6. **Codec.** Brotli-q11 và lzma/zstd-19 nhỏ nhất; zstd-3 *không* nhỏ hơn gzip-6 trên JSON (55 501 vs 48 852) – nó nhanh hơn, không phải chặt hơn. Thời gian nén JSON compact 215 KB trên máy chạy thử: zstd-3 0,85 ms, gzip-6 3,0 ms, Brotli-q5 4,4 ms, lzma-6 60 ms, zstd-19 82 ms, **Brotli-q11 341 ms** (giải nén đều dưới 3 ms) – nên Brotli-q11/zstd-19 chỉ hợp nội dung nén một lần rồi phục vụ nhiều lần. Lưu ý gzip-9 (51 222 B) lại *lớn hơn* gzip-6 (48 852 B) trên dữ liệu này: tăng mức không đảm bảo nhỏ hơn, phải đo (`results/structured/structured.csv`, cột `t_comp_ms`).

![Ma trận định dạng × codec](../results/structured/format_matrix.png)

## 4. Thông điệp nhỏ (mỗi gói một sự kiện) và từ điển

Trung bình byte/thông điệp trên 100 thông điệp kiểm thử (từ điển huấn luyện trên 300 thông điệp khác):

| Định dạng | Thô | gzip-6 | Brotli-q11 | zstd-19 | zstd-19 + từ điển | zlib + từ điển thô |
|---|--:|--:|--:|--:|--:|--:|
| JSON | 215,6 | 182,9 | 158,7 | 173,4 | **72,6** | 95,2 |
| Protobuf | 72,2 | **94,0** | 76,2 | 81,2 | 71,5 | 72,3 |

1. **Nén thông điệp ~70 B bằng gzip làm nó phình ra 30 %** (72,2 → 94,0 B): tiêu đề gzip + bảng Huffman động lớn hơn lượng tiết kiệm. Brotli (+5,5 %) và zstd (+12,5 %) cũng không có lợi.
2. **Từ điển là đòn bẩy cho thông điệp nhỏ**: JSON 215,6 → 72,6 B (−66 %), tức ngang Protobuf thô (72,2 B) mà vẫn đọc được. Protobuf + từ điển hầu như không lợi thêm (71,5 B) vì UUID 16 B đã chiếm phần lớn.
3. Hệ quả: tách *một* chính sách: thông điệp < ~500 B → không nén, hoặc nén có từ điển dùng chung (zstd dictionary; Brotli có từ điển tĩnh dựng sẵn trong HTTP). Từ điển phải được phiên bản hóa và phân phối cho cả hai đầu.

## 5. Phân tích pcap (capture tổng hợp, `samples/sample.pcap`)

184 gói có payload, 65 luồng (5 TCP lớn + 60 truy vấn DNS UDP). Entropy theo gói: trung vị 4,90, p10 3,13, p90 7,86.

| Luồng | Payload | H0 | H1 | gzip-6 theo luồng | gzip-6 theo gói | Brotli-q11 | Khuyến nghị |
|---|--:|--:|--:|--:|--:|--:|---|
| HTTP + JSON | 64 429 | 4,92 | 2,97 | 15 121 (−76,5 %) | 25 852 (−59,9 %) | 13 023 | nén; Brotli tốt nhất |
| HTTP log text | 27 244 | 4,90 | 2,31 | 4 773 (−82,5 %) | 7 860 | 3 923 | nén |
| Protobuf stream | 21 265 | 7,18 | 3,88 | 14 763 (−30,6 %) | 18 148 (−14,7 %) | 13 800 | nén theo luồng/lô |
| HTTP + body đã gzip | 15 872 | 7,99 | 5,73 | 15 895 (+0,1 %) | 16 148 | 15 876 | **không nén lại** |
| "TLS" (ngẫu nhiên) | 40 003 | 8,00 | 6,75 | 40 036 (+0,1 %) | 40 670 (+1,7 %) | 40 007 | **không nén lại** |

1. **Entropy phân tách rõ hai nhóm**: payload có cấu trúc (H0 ≤ 7,2) nén tốt; payload đã nén/mã hóa (H0 ≥ 7,98) không nén được thêm (thậm chí phình +0,1…+1,7 %). Quy tắc kiểm tra nhanh: H0 > 7,5 trên mẫu ≥ 1 KB → bỏ qua nén.
2. **Nén theo gói đắt hơn nén theo luồng.** Với JSON qua HTTP, nén từng gói độc lập (không chia sẻ cửa sổ) tạo ra 25 852 B so với 15 121 B theo luồng (+71 %); Protobuf: 18 148 vs 14 763 B (+23 %). Cần nén ở tầng *luồng/phiên* (HTTP Content-Encoding, gRPC message compression, TLS không nên – xem rủi ro bên dưới).
3. **Trình tự đúng**: nén → mã hóa. Sau mã hóa (TLS) entropy ≈ 8 và mọi thứ vô ích. Entropy cao ở luồng 443 là dấu hiệu "đã mã hóa", không phải lỗi.
4. **Bảo mật.** Nén trước mã hóa trên nội dung trộn bí mật + dữ liệu kẻ tấn công kiểm soát gây rò rỉ qua kích thước (CRIME/BREACH). Đừng bật nén cho response chứa token/CSRF phản chiếu dữ liệu người dùng; TLS-level compression đã bị tắt vì lý do này.

![Entropy theo luồng](../results/pcap/flow_entropy.png)

## 6. Cách đo trên dữ liệu thật

1. Bắt gói bằng Wireshark/tcpdump: `tcpdump -i eth0 -w captures/app.pcap 'port 443 or port 80'` (hoặc Wireshark → *Save As* pcapng/pcap). Nếu có, dùng `SSLKEYLOGFILE` và export HTTP/2 stream đã giải mã để đo **trước** mã hóa – nếu không, mọi luồng TLS chỉ cho entropy ≈ 8.
2. `python -m netentropy pcap captures/app.pcap --out results/app --plots`
3. Với một payload cụ thể (vd. response API đã export): `python -m netentropy file response.json --plots`
4. Ghi nhận đại diện: kích thước thông điệp phân bố thế nào (p50/p90), có nhóm được thì nhóm bao nhiêu thông điệp/lô, CPU ngân sách nén.

## 7. Cây quyết định đề xuất

1. H0 > 7,5 (mẫu ≥ 1 KB) hoặc có magic `1f 8b`/TLS record → **không nén lại**.
2. Kích thước thông điệp < ~500 B → **không nén**, hoặc **từ điển dùng chung** (zstd/Brotli); gộp lô nếu độ trễ cho phép.
3. Truyền tải dài, nhiều thông điệp cùng schema → **nén theo luồng** (cửa sổ chia sẻ), không nén từng gói.
4. Nén động trên đường nóng → **gzip-6 hoặc zstd-3** (nhanh); nội dung tĩnh/cache được → **Brotli-q11 / zstd-19** (nhỏ nhất, nén một lần).
5. Trước khi đổi sang Protobuf/định dạng nhị phân: nén thử JSON bằng Brotli/zstd; chọn kiểu trường sát miền dữ liệu (số nguyên cố định thay `double`, enum thay chuỗi). Nếu dữ liệu gom được, cân nhắc bố cục cột + delta.
6. Loại/rút gọn trường ngẫu nhiên (UUID, timestamp ms, token) – đây là trần entropy thật sự.

## 8. Giới hạn

- Dữ liệu tổng hợp: phân phối giá trị (ít kiểu enum, ID đồng đều) ảnh hưởng tỉ lệ tuyệt đối; **xu hướng** (nén làm mất ưu thế kích thước của Protobuf; từ điển cho thông điệp nhỏ; không nén lại dữ liệu mã hóa) mới là phần tổng quát hóa.
- Thời gian nén lấy tốt nhất trong 1–3 lần chạy trên một máy, mang tính tương đối.
- Ghép luồng chỉ nối payload theo thứ tự đến; không xử lý truyền lại/đảo thứ tự và không tách HTTP header khỏi body.
- Protobuf được mã hóa tay theo wire-format (không dùng `protoc`); schema giả định nằm ở `datasets.py`.
- Đo gzip/Brotli trên máy với các phiên bản `zlib`, `brotli`, `zstandard` ghi trong `requirements.txt`; kết quả byte có thể lệch nhẹ giữa phiên bản.
