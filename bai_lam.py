"""PHẦN LÀM BÀI CỦA NHÓM.

Quy tắc:
  * Tự giải mã mọi cấu trúc từ byte (dùng binio.AnhDia). Cấm thư viện phân tích hệ thống tập tin
    (pytsk3, dfvfs, pyfatfs, libntfs, libext2fs...) và cấm gọi công cụ ngoài (subprocess, os.system).
  * Không cố định offset / số cluster / giá trị của ảnh nhóm: chương trình sẽ chạy trên ảnh ẩn.
  * Không ghi lên ảnh đầu vào; muốn sửa thì img.sao_chep(...).
  * Ghi nhật ký mọi bước quan trọng: self.log.buoc(...), self.log.quyet_dinh(...).
  * Có thể tách mã ra nhiều tệp (vd. ntfs.py, runlist.py) và import vào đây.
"""

from exfat import ExFAT
from case2 import thuc_hien_case2, sua_case2
from case3 import thuc_hien_case3
from case1 import Case1
from case_ext import phuc_hoi_case_ext, lam_hong_kich_thuoc, sua_case_ext
class BaiLam:
    def __init__(self, log):
        self.log = log
    # ------------------------------------------------------------------ --info
    def info(self, img):
        """Đọc ảnh NGUYÊN VẸN, trả về dict:
            {"fs": "fat32|exfat|ntfs|ext4",
             "cluster_size": 4096,                # kích thước cluster/block (byte)
             ...                                  # các tham số khác tuỳ hệ thống (không chấm)
             "files": [{"path": "DATA/A12.JPG", "size": 123456}, ...]}   # chỉ tập tin, không thư mục
        """ 
        return ExFAT(img, self.log).info()
    # ------------------------------------------------------------- tình huống
    def case1(self, img, out):
        """Tình huống 1 — sai tham số boot sector / superblock.
        Suy ra giá trị đúng, rồi trích xuất MỌI tập tin: out.luu("DATA/A12.JPG", data)."""
        Case1(img, self.log).chay(out)

    def case2(self, img, out):
        """Tình huống 2 — sai directory entry. Ghép đúng tên với dữ liệu, lưu các tập tin bị ảnh hưởng
        (lưu thêm cả tập tin không bị ảnh hưởng cũng được)."""
        thuc_hien_case2(img, out, self.log)

    def case3(self, img, out):
        """Tình huống 3 — sai chuỗi vị trí. Ghép mảnh theo nội dung, lưu tập tin JPEG mục tiêu."""
        thuc_hien_case3(img, out, self.log)

    def case_ext(self, img, out):
        """Tình huống mở rộng nhóm đã chọn (khai trong nhom.json)."""
        phuc_hoi_case_ext(img, out, self.log)

    # --------------------------------------------------------------- cộng điểm
    def repair(self, img, case, anh_moi):
        """--repair: sửa trên BẢN SAO và ghi ra anh_moi.
            ban_sua = img.sao_chep(anh_moi)
            ban_sua.ghi_u16(..., ...)
            ban_sua.dong()
        """
        if str(case) == "2":
            sua_case2(img, anh_moi, self.log)
            return
        if str(case) == "ext":
            sua_case_ext(img, anh_moi, self.log)
            return
        raise NotImplementedError(f"repair case {case}")

    def corrupt(self, img, dac_ta, anh_hong):
        """--corrupt: từ ảnh sạch, tạo ảnh hỏng theo đặc tả JSON của nhóm.
        Trả về danh sách vùng đã sửa (giảng viên đối chiếu tự động):
            [{"offset": 1234, "length": 4, "cau_truc": "BPB_RootClus (sector 0)"}, ...]
        Mọi byte thay đổi phải nằm trong các vùng này và không được chạm vùng dữ liệu tập tin."""
        return lam_hong_kich_thuoc(img, dac_ta, anh_hong, self.log)
