# Secure Group Multicast (LKH Key Tree) & ABAC Policy Simulator

## (A) Thông tin Trường, Môn học & Sinh viên

| Thông tin | Chi tiết |
| :--- | :--- |
| **Trường / Khoa** | Khoa Công nghệ Thông tin 2 — Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh |
| **Môn học phần** | `INT1405` — Các Hệ thống Phân tán (Distributed Systems) |
| **Nhóm bài tập** | Nhóm 2 — Bài giữa kỳ (Midterm Exam Labs) |
| **Chương / Bài giảng** | Lecture 10 — Security Mechanisms (Slides 36–40) |
| **Sinh viên thực hiện** | **Lê Vũ Hảo** |
| **Mã sinh viên** | `N23DCCN154` |
| **Email trường** | `n23dccn154@student.ptithcm.edu.vn` |
| **Giảng viên hướng dẫn** | TS. Lê Hà Thanh (`lehathanh@ptithcm.edu.vn`) |

---

## (B) Mô tả bài tập, Hướng dẫn cài đặt & Minh chứng thực thi

### 1. Mô tả bài tập theo yêu cầu môn học
Xây dựng hệ thống truyền thông nhóm bảo mật qua TCP Sockets kết hợp cây phân cấp khóa logic **Logical Key Hierarchy (LKH)** và bộ kiểm soát truy cập dựa trên thuộc tính **ABAC Policy Engine**:
- **LKH Binary Tree (`N = 8`, `h = 3`):** Tự động xoay vòng khóa *O(log N)* khi thành viên tham gia (**Forward Secrecy** — `h = 3` block) hoặc rời nhóm/rớt kết nối (**Backward Secrecy** — `d * h = 6` block).
- **AES-256-GCM Multicast Encryption:** Mã hóa và xác thực gói tin multicast dưới Root Group Key `K_0`.
- **ABAC Policy Engine:** Kiểm định đồng thời thuộc tính Chủ thể (`Role`), Hành động (`multicast`/`publish`), Mức độ phân loại và Khung giờ (`08:00`–`18:00`).

**Tiêu chí đánh giá (Rubric):**
- LKH Binary Tree & Rekeying Logic (35%)
- AES Multicast Encryption & Decryption (30%)
- ABAC Policy Engine Evaluation (25%)
- Code Structure & Design Report (10%)

### 2. Cấu trúc thư mục dự án
- `config.py`, `crypto_utils.py`, `net_protocol.py`: Cấu hình LKH/ABAC, AES-256-GCM và TCP protocol framing.
- `lkh_tree.py`: Cây khóa nhị phân LKH (`h=3, N=8`) và thuật toán cấp/thu hồi khóa `O(log N)`.
- `abac_engine.py`: Bộ đánh giá chính sách ABAC (Subject Role, Action, Clearance, Time window).
- `server.py`, `client.py`: Key Server quản lý cây khóa và các Group Client kết nối qua TCP.
- `run_demo.py`, `verify_security.py`: Kịch bản demo toàn diện và 7 unit tests mật mã học.
- `requirements.txt`: Khai báo phụ thuộc (`cryptography`).
- `output/run_output.txt`: Kết quả chạy demo thực tế.
- `screenshots/demo_output.png`: Ảnh chụp màn hình kết quả chạy.
- `docs/Bao_Cao_Lab10_Secure_Group_Multicast_LKH_ABAC.docx`: Báo cáo thiết kế và kiểm chứng bảo mật.

### 3. Môi trường & Hướng dẫn cài đặt
- **Công nghệ sử dụng:** Python 3.8+, thư viện `cryptography` (AES-256-GCM).
- **Cài đặt phụ thuộc:**
```bash
pip install -r requirements.txt
```

### 4. Cách thực thi (chạy) chương trình
```bash
# 1. Chạy kịch bản demo đầy đủ qua TCP Socket (Join, ABAC Pass/Deny, Leave, Forward/Backward Secrecy)
python run_demo.py

# 2. Chạy bộ kiểm thử mật mã tự động (7/7 OK)
python verify_security.py -v
```

### 5. Ảnh chụp màn hình kết quả chạy chương trình
![Kết quả chạy chương trình Lab 10](screenshots/demo_output.png)

### 6. Báo cáo thiết kế, Phân tích kỹ thuật & Kết quả kiểm thử
#### 6.1. Cây khóa LKH `O(log N)` & So sánh chi phí
- **Cấu trúc cây:** Cây nhị phân chiều cao `h = 3`, bậc `d = 2`, tối đa `N = 8` lá (`15` nút tổng cộng). Mỗi thành viên giữ `h + 1 = 4` khóa (khóa lá riêng, các KEK trên đường đi và khóa gốc `K_0`).
- **Join (Forward Secrecy):** Làm mới `h = 3` khóa tổ tiên và mã hóa dưới khóa cũ tương ứng -> thành viên mới (`CLIENT_4`) không giải mã được bản tin đã gửi trước lúc tham gia (lỗi `InvalidTag` của AES-256-GCM).
- **Leave / Mất kết nối đột ngột (Backward Secrecy):** Xóa khóa lá rời nhóm và tạo mới `h` KEK từ dưới lên, phát đúng `d * h = 2 * 3 = 6` block mã hóa bằng các khóa con còn lại (thay vì `N - 1` khóa đơn lẻ ở mô hình phẳng). Khi client rớt mạng bất ngờ không gửi `LEAVE`, Server vẫn tự thu hồi cây khóa và phát `LKH_REKEY` để tránh lệch khóa `K_0` cho nhóm.

#### 6.2. ABAC Policy Engine & Kết quả kiểm chứng (`verify_security.py`: 7/7 OK)
- Chỉ cho phép hành động `multicast`/`publish`, vai trò `Publisher`/`Admin`, cấp độ phân loại phù hợp và khung giờ `08:00`–`18:00` (`CLIENT_2` vai trò `Subscriber` hoặc `CLIENT_1` lúc `22:30` đều bị `DENIED`).
- Toàn bộ 7 kiểm thử mật mã học (`verify_security.py`) và demo TCP Socket (`run_demo.py`) đều đạt 100% tiêu chí Rubric.

- Log đầy đủ của lần chạy kiểm thử gần nhất: [`output/run_output.txt`](output/run_output.txt)
- Báo cáo chi tiết định dạng Word đính kèm: [`docs/Bao_Cao_Lab10_Secure_Group_Multicast_LKH_ABAC.docx`](docs/Bao_Cao_Lab10_Secure_Group_Multicast_LKH_ABAC.docx)
