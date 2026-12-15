# Xây dựng và đánh giá phương pháp nhận diện các hoạt động mạng bất thường từ PCAP

## 1. Thông tin chung & Mục tiêu đề tài

- **Tên đề tài:** Xây dựng và đánh giá phương pháp nhận diện các hoạt động mạng bất thường từ PCAP
- **Người thực hiện:** Lê Nguyễn Quốc Bảo — Khoa Công nghệ Thông tin, Trường Đại học Sài Gòn

### Mục tiêu nghiên cứu

Đề tài tập trung nghiên cứu phương pháp phân tích lưu lượng mạng ở mức gói tin thông qua **Wireshark**, tự xây dựng bộ dữ liệu PCAP có gán nhãn trong môi trường Lab cô lập, xác định bộ chỉ dấu mạng (**Network Indicators**) đặc trưng theo từng tầng giao thức và phát triển công cụ dòng lệnh (CLI) bằng **Python** (`scapy`, `pandas`) nhằm phát hiện tự động **6 kịch bản hoạt động mạng bất thường**:

1. **Port scanning:** Quét cổng dò dịch vụ đang mở (`TCP SYN Scan` / `TCP Connect Scan`).
2. **Ping sweep:** Quét dò các máy đang hoạt động trong dải mạng bằng `ICMP Echo Request`.
3. **ARP spoofing:** Tấn công giả mạo ánh xạ địa chỉ IP–MAC ở tầng Liên kết dữ liệu (Layer 2).
4. **DoS đơn giản (SYN Flood):** Gây cạn kiệt tài nguyên kết nối bán mở bằng lưu lượng gói `TCP SYN` cường độ cao.
5. **DNS bất thường:** Hành vi `DNS Tunneling` (tên miền truy vấn dài, entropy cao, bản ghi `TXT`/`NULL`) và `NXDOMAIN Flood`.
6. **HTTP traffic bất thường:** Rà quét thư mục/tệp ẩn phát sinh nhiều mã phản hồi `404`/`403`, sử dụng `User-Agent` của công cụ tự động hoặc chứa payload nghi vấn trong URI/tham số.

---

## 2. Kiến trúc hệ thống 3 tầng (`src/`)

Hệ thống phân tích tự động được thiết kế theo mô hình đường ống 3 tầng nhằm đảm bảo tính sạch của dữ liệu đầu vào, khả năng giải thích chỉ dấu cho chuyên viên vận hành an ninh mạng (SOC) và độ chính xác khi đánh giá định lượng:

```text
PCAP / PCAPNG ──► [ Tầng 1: packet_quality.py ] ──► [ Tầng 2: indicators.py ] ──► [ Tầng 3: detectors.py / evaluator.py ]
                   Kiểm tra toàn vẹn & lọc          Cửa sổ trượt Δt = 5s &          Đối chiếu ngưỡng, gán nhãn trạng thái,
                   gói cắt cụt / malformed          trích xuất chỉ dấu 6 kịch bản   xuất báo cáo SOC & tính P / R / F1
```

- **Tầng 1 — Tiền kiểm tra chất lượng gói tin (`src/packet_quality.py`):**
  - Đọc tệp `.pcap` / `.pcapng` bằng `Scapy`.
  - Kiểm tra tính toàn vẹn của tệp bắt gói (capture length so với wire length), loại bỏ các gói tin bị cắt cụt (*truncated*) hoặc sai định dạng (*malformed packets*) trước khi trích xuất đặc trưng, đồng thời ghi nhận thống kê chất lượng dữ liệu đầu vào.
- **Tầng 2 — Trích xuất chỉ số mạng (`src/indicators.py`):**
  - Nhóm các gói tin hợp lệ theo **cửa sổ trượt thời gian** ($\Delta t = 5\text{s}$).
  - Tính toán các chỉ dấu mạng theo từng cặp nguồn/đích hoặc thực thể mạng: số lượng cổng đích phân biệt (*unique destination ports*), số lượng IP đích phân biệt (*unique destination IPs*), tỷ lệ gói `SYN`/`SYN-ACK` và tốc độ gói trên giây (PPS), xung đột ánh xạ IP–MAC trong gói tin ARP, tỷ lệ phản hồi `NXDOMAIN`, độ dài và độ hỗn loạn (*Shannon entropy*) của tên miền DNS, tần suất mã lỗi HTTP `404`/`403` và dấu hiệu `User-Agent`/payload.
  - Phân tách rõ cơ chế nhận diện giữa **Port Scan** (phân tán lưu lượng qua nhiều cổng đích khác nhau với tốc độ vừa/cao) và **SYN Flood DoS** (tập trung tốc độ gói `SYN` cực cao vào một hoặc rất ít cổng dịch vụ mục tiêu).
- **Tầng 3 — Bộ luật phát hiện & Đánh giá (`src/detectors.py`, `src/evaluator.py`, `src/main.py`):**
  - `detectors.py`: Nạp bộ ngưỡng phát hiện đã hiệu chỉnh từ `configs/thresholds.yaml`, áp dụng bộ luật theo từng kịch bản để phân loại mỗi cửa sổ thời gian thành 3 trạng thái:
    - `Normal`: Lưu lượng nằm trong vùng hoạt động bình thường.
    - `Anomalous`: Vượt ngưỡng cảnh báo rõ ràng theo đặc trưng kịch bản.
    - `Review`: Nằm trong vùng cận ngưỡng, cần chuyên gia SOC kiểm tra lại thủ công trên Wireshark.
  - `evaluator.py`: Đối chiếu tập cảnh báo sinh ra với tệp nhãn chuẩn `data/ground_truth/ground_truth.csv` để tính các chỉ số **TP, FP, FN, Precision, Recall và F1-score** cho từng kịch bản và toàn bộ hệ thống.
  - `main.py`: Cung cấp giao diện dòng lệnh (CLI) thống nhất để phân tích tệp PCAP, xuất báo cáo `outputs/alerts/alerts_report.{csv,json}` và bảng tổng hợp đánh giá `outputs/metrics/evaluation_summary.csv`.

---

## 3. Môi trường Lab & Bộ dữ liệu PCAP (`data/raw_pcap/`)

### Mô hình mạng Lab cô lập

Toàn bộ dữ liệu thực nghiệm được tạo và thu thập trên **VMware Workstation Pro** sử dụng chế độ mạng **Host-only** (`192.168.56.0/24`) cô lập hoàn toàn với mạng ngoài:

| Vai trò | Hệ điều hành | Địa chỉ IP | Chức năng trong Lab |
| :--- | :--- | :--- | :--- |
| **Attacker** | Kali Linux | `192.168.56.101` | Thực thi các kịch bản quét mạng, giả mạo ARP, DoS và bất thường lớp ứng dụng |
| **Victim / Capture** | Ubuntu Server | `192.168.56.102` | Vận hành dịch vụ đích (HTTP, DNS) và thu thập lưu lượng bằng `tcpdump` |

### Bộ 8 tệp PCAP chuẩn

| Tên tệp | Loại lưu lượng | Mục đích sử dụng |
| :--- | :--- | :--- |
| `00_normal_baseline.pcapng` | Lưu lượng nền sạch (Web HTTP, DNS, Ping, truyền tải tệp) | Đối chứng hành vi bình thường và hiệu chỉnh ngưỡng `thresholds.yaml` |
| `01_port_scan.pcapng` | Quét cổng TCP (`SYN Scan` / `Connect Scan`) | Phân tích và kiểm thử nhận diện kịch bản Port Scanning |
| `02_ping_sweep.pcapng` | Quét dò máy sống bằng `ICMP Echo Request` | Phân tích và kiểm thử nhận diện kịch bản Ping Sweep |
| `03_arp_spoof.pcapng` | Giả mạo gói tin phản hồi ARP (ARP Reply) | Phân tích và kiểm thử nhận diện xung đột IP–MAC |
| `04_simple_dos.pcapng` | Tấn công từ chối dịch vụ `TCP SYN Flood` | Phân tích lưu lượng PPS cao tập trung một cổng đích |
| `05_dns_anomaly.pcapng` | `DNS Tunneling` và `NXDOMAIN Flood` | Phân tích entropy tên miền, độ dài truy vấn và tỷ lệ lỗi DNS |
| `06_http_anomaly.pcapng` | Rà quét thư mục HTTP (`404`/`403`), công cụ tự động | Phân tích mã trạng thái HTTP, `User-Agent` và chuỗi payload |
| `07_mixed_eval.pcapng` | Tập hỗn hợp gồm lưu lượng nền sạch xen kẽ cả 6 kịch bản | Đánh giá định lượng toàn diện (Precision, Recall, F1) dựa trên `ground_truth.csv` |

---

## 4. Bảng tổng hợp 6 kịch bản & Bộ lọc Wireshark (Display Filters)

| STT | Kịch bản bất thường | Công cụ tạo mẫu Lab | Dấu hiệu nhận diện (Network Indicators) | Wireshark Display Filter tương ứng |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Port scanning** | `nmap` (`-sS`, `-sT`) | Số lượng cổng đích phân biệt trên cùng một `src_ip` tăng đột biến trong cửa sổ $\Delta t$; tỷ lệ gói `SYN` kèm `RST`/`ICMP unreachable` cao; kích thước gói nhỏ, đồng đều. | `tcp.flags.syn == 1 and tcp.flags.ack == 0` |
| 2 | **Ping sweep** | `nmap -sn`, `fping` | Một `src_ip` gửi liên tiếp nhiều gói `ICMP Echo Request` (`type 8`) tới nhiều `dst_ip` phân biệt trong dải mạng nội bộ trong khoảng thời gian ngắn. | `icmp.type == 8` |
| 3 | **ARP spoofing** | `arpspoof`, `ettercap` | Một địa chỉ IP gắn với nhiều địa chỉ MAC khác nhau (hoặc một MAC nhận nhiều IP bất thường); tần suất gói `ARP Reply` (`opcode 2`) gửi chủ động (*unsolicited*) tăng cao. | `arp.duplicate-address-detected or arp.duplicate-address-frame` |
| 4 | **DoS đơn giản (SYN Flood)** | `hping3 -S --flood` | Tốc độ gói trên giây (PPS) của gói `TCP SYN` không có `ACK` tăng vọt và **tập trung vào 1 cổng đích duy nhất**; không hoàn tất bắt tay 3 bước (`SYN-ACK` không kèm `ACK` phản hồi). | `tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.dstport == 80` |
| 5 | **DNS bất thường** | `dnscat2` / `iodine` / script tạo `NXDOMAIN` | Tên miền con (`subdomain`) có độ dài lớn bất thường, giá trị *Shannon entropy* cao; tỷ lệ phản hồi lỗi `NXDOMAIN` (`rcode == 3`) cao hoặc truy vấn nhiều bản ghi `TXT`/`NULL`. | `dns.flags.rcode == 3 or dns.qry.name.len > 50` |
| 6 | **HTTP traffic bất thường** | `gobuster`, `dirb`, `sqlmap`, `curl` | Tỷ lệ phản hồi `404 Not Found` / `403 Forbidden` tăng đột biến trên một `src_ip`; `User-Agent` mang dấu hiệu công cụ quét tự động hoặc URI chứa mẫu payload bất thường. | `http.response.code == 404 or http.response.code == 403 or http.user_agent contains "gobuster"` |

---

## 5. Cây cấu trúc thư mục dự án

```text
pcap-anomaly-detection/
├── configs/
│   ├── lab_network.yaml             # Khai báo IP/MAC cố định của Lab (Kali Attacker, Ubuntu Victim, Gateway)
│   └── thresholds.yaml              # Lưu bộ ngưỡng phát hiện (Δt = 5s) đã hiệu chỉnh từ tệp nền sạch
│
├── data/
│   ├── raw_pcap/                    # Kho dữ liệu PCAP thu thập từ Lab (8 tệp chuẩn)
│   │   ├── 00_normal_baseline.pcapng
│   │   ├── 01_port_scan.pcapng
│   │   ├── 02_ping_sweep.pcapng
│   │   ├── 03_arp_spoof.pcapng
│   │   ├── 04_simple_dos.pcapng
│   │   ├── 05_dns_anomaly.pcapng
│   │   ├── 06_http_anomaly.pcapng
│   │   └── 07_mixed_eval.pcapng
│   └── ground_truth/
│       ├── ground_truth.csv         # Nhãn chuẩn: start_time, end_time, attack_type, src_ip, dst_ip
│       └── capture_notes.md         # Nhật ký câu lệnh và mốc thời gian thực hiện từng kịch bản
│
├── lab_scripts/
│   ├── victim_capture.sh            # Script chạy tcpdump trên Ubuntu Server để bắt gói không rơi frame
│   ├── gen_normal_traffic.sh        # Script giả lập lưu lượng sạch (Web HTTP, DNS, Ping, tải file)
│   └── gen_attack_scenarios.sh      # Script kích hoạt lần lượt 6 kịch bản tấn công trên Kali Linux
│
├── wireshark_analysis/
│   ├── display_filters.md           # Bảng tổng hợp Display Filter & quy tắc nhận diện thủ công cho 6 kịch bản
│   └── screenshots/                 # Ảnh chụp minh chứng từ Wireshark (I/O Graphs, Conversations, Expert Info)
│       ├── 01_port_scan_conv.png
│       ├── 02_ping_sweep_endpoints.png
│       ├── 03_arp_spoof_duplicate.png
│       ├── 04_dos_syn_iograph.png
│       ├── 05_dns_nxdomain_stats.png
│       └── 06_http_404_counter.png
│
├── src/
│   ├── __init__.py
│   ├── packet_quality.py            # Tầng 1: Nạp PCAP (Scapy), kiểm tra toàn vẹn & lọc gói cắt cụt/malformed
│   ├── indicators.py                # Tầng 2: Chia cửa sổ trượt thời gian Δt và trích xuất chỉ dấu 6 kịch bản
│   ├── detectors.py                 # Tầng 3: Đối chiếu ngưỡng, phân loại Normal / Anomalous / Review
│   ├── evaluator.py                 # Đối chiếu cảnh báo với ground_truth.csv để tính Precision, Recall, F1
│   └── main.py                      # Giao diện dòng lệnh (CLI) chạy phân tích PCAP hoặc đánh giá định lượng
│
├── outputs/
│   ├── alerts/                      # Kết quả cảnh báo xuất ra cho chuyên gia SOC đối chiếu
│   │   ├── alerts_report.csv
│   │   └── alerts_report.json
│   └── metrics/
│       └── evaluation_summary.csv   # Bảng tổng hợp TP, FP, FN, Precision, Recall, F1 cho từng kịch bản
│
├── tests/
│   ├── test_indicators.py           # Kiểm thử đơn vị (pytest) cho hàm tính entropy DNS, PPS, đếm cổng/IP
│   └── test_detectors.py            # Kiểm thử bộ luật phân biệt Port Scan với SYN Flood DoS, ARP spoofing
│
├── docs/
│   ├── architecture_diagram.drawio  # File sơ đồ kiến trúc hệ thống (chỉnh sửa trực tiếp trên Draw.io)
│   └── report_figures/              # Biểu đồ và hình ảnh xuất độ phân giải cao để chèn vào báo cáo/slide
│
├── .gitignore                       # Loại trừ file tạm Python (__pycache__), venv và các file PCAP quá lớn
├── requirements.txt                 # Danh sách thư viện: scapy, pandas, pyyaml, pytest
└── README.md                        # Tài liệu hướng dẫn cài đặt, tái lập Lab và chạy CLI
```

---

## 6. Hướng dẫn cài đặt & Lộ trình triển khai

### Cài đặt môi trường Python

Khuyến nghị sử dụng Python 3.10 trở lên trong môi trường ảo (`venv`):

```bash
# 1. Tạo và kích hoạt môi trường ảo
python -m venv .venv

# Trên Linux / macOS:
source .venv/bin/activate
# Trên Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt các thư viện phụ thuộc
pip install scapy pandas pyyaml pytest
# (Hoặc khi đã có tệp requirements.txt: pip install -r requirements.txt)
```

### Chạy công cụ phân tích CLI (dự kiến)

Sau khi hoàn thiện mã nguồn trong `src/` và dữ liệu trong `data/`, chạy phân tích một tệp PCAP từ thư mục gốc dự án bằng lệnh:

```bash
python -m src.main --input data/raw_pcap/07_mixed_eval.pcapng
```

### Lộ trình triển khai 4 giai đoạn

| Giai đoạn | Nội dung trọng tâm | Kết quả đầu ra chính |
| :---: | :--- | :--- |
| **Giai đoạn 1** | **Dựng Lab & Thu thập PCAP** | Thiết lập mạng Host-only VMware (`192.168.56.0/24`), hoàn thiện `lab_scripts/`, thu thập đủ 8 tệp `.pcapng` và ghi nhận `ground_truth.csv`. |
| **Giai đoạn 2** | **Phân tích Wireshark Tầng 2–4** | Xây dựng Display Filters, I/O Graphs, Conversations cho Port Scan, Ping Sweep, ARP Spoofing, SYN Flood; lưu minh chứng vào `wireshark_analysis/`. |
| **Giai đoạn 3** | **Phân tích Tầng 7 & Lập trình Python** | Phân tích DNS & HTTP bất thường; hiệu chỉnh `thresholds.yaml`; hiện thực hóa kiến trúc 3 tầng trong `src/` và viết unit tests (`tests/`). |
| **Giai đoạn 4** | **Đánh giá định lượng & Hoàn thiện báo cáo** | Chạy đánh giá trên `07_mixed_eval.pcapng`, tổng hợp `evaluation_summary.csv` (Precision, Recall, F1), xuất biểu đồ và hoàn thiện báo cáo đồ án. |
