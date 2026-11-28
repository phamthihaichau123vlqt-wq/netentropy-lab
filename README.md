# netentropy-lab

Đo **entropy** của gói/luồng mạng và so sánh **gzip / zlib / Brotli / zstd** trên dữ liệu ứng dụng có cấu trúc (JSON, NDJSON, Protobuf). Kèm báo cáo hướng nén tối ưu: [`docs/REPORT.md`](docs/REPORT.md).

## Có gì trong repo

| Thành phần | Mô tả |
|---|---|
| `netentropy/entropy.py` | H0, entropy có điều kiện H(X\|X₋₁), entropy k-gram, entropy cửa sổ trượt |
| `netentropy/compressors.py` | gzip/zlib/raw-deflate/Brotli/zstd/bz2/lzma, benchmark có kiểm tra round-trip, từ điển (zstd, zlib) |
| `netentropy/pcap_tools.py` | đọc pcap/pcapng bằng scapy, gom luồng 5-tuple, tạo pcap mẫu |
| `netentropy/datasets.py` | sinh sự kiện giả lập; mã hóa JSON/NDJSON/Protobuf (wire-format) / columnar |
| `netentropy/plots.py` | biểu đồ entropy theo vị trí, theo luồng, ma trận định dạng × codec |
| `results/` | kết quả (CSV + PNG) đã chạy sẵn |
| `tests/` | pytest (entropy, round-trip codec, varint, từ điển, pcap) |

## Cài đặt

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q
```

## Sử dụng

```bash
# 1) Phân tích pcap từ Wireshark/tcpdump: entropy + nén theo luồng/gói + khuyến nghị
python -m netentropy pcap captures/app.pcap --out results/app --plots

# 2) So sánh JSON / NDJSON / Protobuf × gzip / Brotli / zstd / lzma (+ thông điệp nhỏ + từ điển)
python -m netentropy structured --n 1000
python -m netentropy structured --n 1000 --id-style int --out results/structured_intid

# 3) Đo một file bất kỳ
python -m netentropy file response.json --plots

# 4) Tạo pcap tổng hợp để thử ngay
python -m netentropy sample-pcap samples/sample.pcap
```

Đầu ra: `flows.csv`, `structured.csv`, `small_messages.csv`, các PNG trong thư mục `--out`.

## Quy trình với Wireshark

1. Bắt gói (Wireshark hoặc `tcpdump -i eth0 -w captures/app.pcap`), lưu `.pcap`/`.pcapng`.
2. Để đo dữ liệu *trước* mã hóa, đặt biến `SSLKEYLOGFILE` cho trình duyệt/ứng dụng và export luồng đã giải mã, hoặc đo trực tiếp response đã lưu bằng `netentropy file`.
3. Chạy lệnh `pcap` ở trên. Đừng commit capture thật (đã có trong `.gitignore`) vì có thể chứa dữ liệu nhạy cảm.

## Kết quả nổi bật (dữ liệu tổng hợp, 1000 sự kiện)

- JSON compact → Protobuf nhỏ hơn 3,0× khi thô, nhưng sau gzip-6 chỉ còn nhỏ hơn 3,9 %, và sau Brotli-q11 lại lớn hơn 5,7 % — do trường `double` ngẫu nhiên. Đổi sang số nguyên cố định đảo ngược kết quả (−8,6 % so với JSON ở Brotli-q11).
- Nén thông điệp nhỏ (~72 B Protobuf) bằng gzip làm nó **tăng 30 %**; từ điển zstd đưa JSON 216 → 73 B.
- Luồng đã mã hóa/nén có H0 ≥ 7,98 — nén lại không có lợi (+0,1…+1,7 %).
- Nén theo gói tốn hơn nén theo luồng +71 % (JSON qua HTTP).

Chi tiết, bảng số liệu và cây quyết định: [`docs/REPORT.md`](docs/REPORT.md).

## Giới hạn

Dữ liệu và pcap trong repo là tổng hợp để tái lập; hãy chạy trên lưu lượng thật của bạn. Ghép luồng chỉ nối payload theo thứ tự đến (không tái hợp TCP đầy đủ). Ước lượng H1 thiên thấp với mẫu nhỏ (xem báo cáo mục 1).

## Giấy phép

MIT
