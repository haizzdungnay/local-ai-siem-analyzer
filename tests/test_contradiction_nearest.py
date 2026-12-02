"""contradiction_check: từ "thành công" chỉ gắn cờ khi nhóm rule gần nhất chứa rule thất bại (job #285)."""
import pytest

from overclaim import find_contradictions

CLAUSE_285 = "Hành động sudo thành công (rule 5402, 5407) và sử dụng tài khoản www-data (rule 5503)"


def test_job_285_clause_is_clean():
    assert find_contradictions(CLAUSE_285) == []


@pytest.mark.parametrize("text,flagged", [
    # "thành công" gắn nhóm (5402, 5503) có rule thất bại -> vẫn cắm cờ
    ("sudo thành công (rule 5402, 5503)", True),
    # không trích rule thành công nào -> hành vi cũ
    ("Đăng nhập thành công (5760)", True),
    # rule thất bại gần từ hơn rule thành công
    ("5503 thành công, liên quan 5402", True),
    # tiếng Anh: succeeded gắn (5402); 5503 thuộc vế sau
    ("sudo succeeded (5402) while 5503 shows www-data", False),
    # 40112 không phải rule thành công/thất bại: không kích hoạt, không miễn trừ
    ("đăng nhập thành công (40112)", False),
    ("đăng nhập thành công (40112) và 5503", True),
    # id lạ không tính là rule thành công -> không được miễn trừ
    ("đăng nhập thành công (99999) và 5503", True),
    # hòa khoảng cách: nhóm đứng sau từ được chọn
    ("5402 thành công 5503", True),
])
def test_nearest_group(text, flagged):
    assert bool(find_contradictions(text)) is flagged


def test_failure_word_still_skips_clause():
    # _FAILURE ("thất bại") bỏ qua cả mệnh đề trước khi xét nhóm gần nhất: 5760 không bị cắm cờ.
    assert find_contradictions("đăng nhập thành công (5715) sau nhiều lần thất bại 5760") == []


def test_negated_success_word_ignored():
    assert find_contradictions("không thành công (5402) rồi 5503") == []
