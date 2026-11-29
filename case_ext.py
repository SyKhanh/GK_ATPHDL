import zlib

from exfat import ExFAT, _fat_chain
from tienich import exfat_set_checksum


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PNG_SIZE = 64 * 1024 * 1024

def doc_png(blocks):
    blocks = iter(blocks)
    data = bytearray()

    def doc_den(n):
        if n > MAX_PNG_SIZE:
            raise ValueError("PNG vượt giới hạn phục hồi")

        while len(data) < n:
            block = next(blocks, None)

            if block is None:
                raise ValueError("Thiếu dữ liệu PNG")

            data.extend(block)

    doc_den(8)

    if data[:8] != PNG_SIGNATURE:
        raise ValueError("Sai PNG Signature")

    p = 8
    co_idat = False

    while True:
        # Đọc Length và Chunk Type
        doc_den(p + 8)

        length = int.from_bytes(
            data[p:p + 4], "big"
        )

        chunk_type = bytes(data[p + 4:p + 8])

        # Kiểm tra chunk đầu tiên
        if p == 8:
            if chunk_type != b"IHDR" or length != 13:
                raise ValueError("IHDR không hợp lệ")

        # Length + Type + Data + CRC
        end = p + 12 + length

        doc_den(end)

        # CRC được lưu trong chunk
        crc_luu = int.from_bytes(
            data[end - 4:end], "big"
        )

        # Tính lại CRC trên Type và Data
        crc_tinh = zlib.crc32(
            data[p + 4:end - 4]
        ) & 0xFFFFFFFF

        if crc_luu != crc_tinh:
            raise ValueError("PNG Chunk CRC không khớp")

        if chunk_type == b"IDAT":
            co_idat = True

        # Gặp chunk kết thúc
        if chunk_type == b"IEND":
            if length != 0 or not co_idat:
                raise ValueError("IEND không hợp lệ")

            return bytes(data[:end])

        # Chuyển sang chunk tiếp theo
        p = end

def lam_hong_kich_thuoc(img, dac_ta, anh_hong, log):

    if dac_ta.get("tinh_huong") != "ext-size":
        raise ValueError("Sai tình huống mở rộng")

    if dac_ta.get("fs") != "exfat":
        raise ValueError("Sai hệ thống tập tin")

    if dac_ta.get("chon_file") != "first_valid_png":
        raise ValueError("Sai cách chọn tập tin")

    if (dac_ta.get("DataLength") != 0
            or dac_ta.get("ValidDataLength") != 0):
        raise ValueError("Kịch bản yêu cầu ghi 0 hai trường")

    fs = ExFAT(img, log)
    files = fs.liet_ke_file()

    target = None

    # Tìm tập tin PNG phù hợp
    for e in files:

        if not e["path"].lower().endswith(".png"):
            continue

        if not e["checksum_khop"]:
            continue

        if e["kich_thuoc"] <= 0:
            continue

        if e["kich_thuoc"] != e["valid_length"]:
            continue

        if e["kich_thuoc"] > MAX_PNG_SIZE:
            continue

        # Kiểm tra PNG trước khi tạo lỗi
        try:
            data = fs.doc_file(e)

            if doc_png([data]) != data:
                continue

        except ValueError:
            continue

        target = e
        break

    if target is None:
        raise ValueError("Không tìm thấy PNG phù hợp")

    # Offset vật lý của Stream Extension Entry
    stream_offset = target["stream_offset"]

    valid_offset = stream_offset + 0x08
    size_offset = stream_offset + 0x18

    log.quyet_dinh(
        "Chọn tập tin để làm hỏng",
        path=target["path"],
        kich_thuoc=target["kich_thuoc"],
        cluster_dau=target["cluster_dau"]
    )

    # Chỉ sửa trên bản sao ảnh đĩa
    with img.sao_chep(anh_hong) as ban_hong:

        ban_hong.ghi_u64(valid_offset, 0)
        ban_hong.ghi_u64(size_offset, 0)

    log.buoc(
        "Ghi ValidDataLength = 0",
        offset=valid_offset,
        gia_tri=0
    )

    log.buoc(
        "Ghi DataLength = 0",
        offset=size_offset,
        gia_tri=0
    )

    return [
        {
            "offset": valid_offset,
            "length": 8,
            "cau_truc": (
                "ValidDataLength cua " + target["path"]
            )
        },
        {
            "offset": size_offset,
            "length": 8,
            "cau_truc": (
                "DataLength cua " + target["path"]
            )
        }
    ]

def doc_cluster_phuc_hoi(fs, entry, files, log):
    first = entry["cluster_dau"]
    fs.offset_cluster(first)
    bitmap = fs.doc_bitmap()
    occupied = set()

    for e in files:
        if e["path"] == entry["path"]:
            continue
        for start, count in fs.file_runs(e):
            occupied.update(
                range(start, start + count)
            )
    # NoFatChain = 1
    if entry["lien_tuc"]:
        log.quyet_dinh(
            "Doc cac cluster lien tiep",
            cluster_dau=first
        )
        chain = range(first, fs.count + 2)

    # NoFatChain = 0
    else:
        log.quyet_dinh(
            "Doc cluster theo chuoi FAT",
            cluster_dau=first
        )
        chain = _fat_chain(
            fs.img,
            first,
            fs.active_fat,
            fs.count
        )

    for cluster in chain:
        if cluster in occupied:
            break
        if not fs.da_cap_phat(bitmap, cluster):
            break
        offset = fs.offset_cluster(cluster)
        log.buoc(
            "Doc cluster phuc hoi",
            offset=offset,
            gia_tri=cluster
        )
        yield fs.doc_cluster(cluster)

def kiem_tra_kich_thuoc(entry, size):
    raw = bytearray(entry["entry_set"])
    # Checksum gốc trong File Directory Entry
    checksum_goc = int.from_bytes(
        raw[2:4], "little"
    )
    # Stream Extension bắt đầu tại byte 32
    stream = 32
    size_bytes = size.to_bytes(8, "little")
    # Thử phục hồi ValidDataLength
    raw[stream + 0x08:stream + 0x10] = size_bytes
    # Thử phục hồi DataLength
    raw[stream + 0x18:stream + 0x20] = size_bytes
    checksum_moi = exfat_set_checksum(raw)

    return checksum_moi == checksum_goc


def phuc_hoi_case_ext(img, out, log):
    fs = ExFAT(img, log)
    files = fs.liet_ke_file()
    recovered = 0
    for e in files:
        # Chỉ xét tập tin PNG
        if not e["path"].lower().endswith(".png"):
            continue
        # Nhận diện tình huống sai kích thước
        if not (
            e["kich_thuoc"] == 0
            and e["valid_length"] == 0
            and e["cluster_dau"] >= 2
        ):
            continue
        log.quyet_dinh(
            "Phat hien tap tin sai kich thuoc",
            path=e["path"],
            cluster_dau=e["cluster_dau"],
            checksum_khop=e["checksum_khop"]
        )

        # Đọc các cluster mà không phụ thuộc DataLength
        blocks = doc_cluster_phuc_hoi(
            fs, e, files, log
        )
        # Phân tích nội dung đến hết IEND
        data = doc_png(blocks)
        # Suy ra kích thước ban đầu
        size = len(data)
        # Kiểm tra lại SetChecksum
        if not kiem_tra_kich_thuoc(e, size):
            log.canh_bao(
                "Kich thuoc suy luan khong khop checksum",
                path=e["path"],
                size=size
            )
            raise ValueError(
                "Khong xac minh duoc kich thuoc goc"
            )
        log.quyet_dinh(
            "Xac minh kich thuoc thanh cong",
            path=e["path"],
            DataLength=size,
            ValidDataLength=size
        )
        # Phục hồi ra thư mục kết quả
        out.luu(e["path"], data)
        recovered += 1
    if recovered == 0:
        raise ValueError(
            "Khong tim thay tap tin bi hong kich thuoc"
        )
    log.quyet_dinh(
        "Hoan tat case ext",
        so_file_phuc_hoi=recovered
    )

def sua_case_ext(img, anh_moi, log):
    fs = ExFAT(img, log)
    files = fs.liet_ke_file()
    danh_sach_sua = []
    for e in files:
        # Chỉ xét tập tin PNG
        if not e["path"].lower().endswith(".png"):
            continue
        # Phát hiện tập tin bị sai kích thước
        if not (
            e["kich_thuoc"] == 0
            and e["valid_length"] == 0
            and e["cluster_dau"] >= 2
        ):
            continue
        # Đọc nội dung từ các cluster
        blocks = doc_cluster_phuc_hoi(fs, e, files, log)
        # Đọc PNG đến hết IEND
        data = doc_png(blocks)
        # Xác định kích thước thực
        size = len(data)

        # Kiểm tra kích thước bằng SetChecksum
        if not kiem_tra_kich_thuoc(e, size):
            raise ValueError(
                f"Kich thuoc khong khop checksum: {e['path']}"
            )

        danh_sach_sua.append((e, size))

    if not danh_sach_sua:
        raise ValueError("Khong tim thay file bi hong")

    # Tạo bản sao ảnh đĩa để sửa
    with img.sao_chep(anh_moi) as ban_sua:
        for e, size in danh_sach_sua:
            offset = e["stream_offset"]
            # Khôi phục ValidDataLength
            ban_sua.ghi_u64(offset + 0x08, size)
            # Khôi phục DataLength
            ban_sua.ghi_u64(offset + 0x18, size)
            log.buoc(
                "Khoi phuc ValidDataLength",
                offset=offset + 0x08,
                gia_tri=size
            )
            log.buoc(
                "Khoi phuc DataLength",
                offset=offset + 0x18,
                gia_tri=size
            )
            log.quyet_dinh(
                "Sua metadata thanh cong",
                path=e["path"],
                kich_thuoc=size
            )