from bharatid import redact, scan


def test_aadhaar_dots_and_unicode_digits():
    for sample in ("2345.6789.0124", "२३४५ ६७८९ ०१२४", "２３４５ ６７８９ ０１２４"):
        matches = scan(sample)
        assert [m.type for m in matches] == ["aadhaar"]
        assert matches[0].text == sample
        assert sample[matches[0].start:matches[0].end] == sample
        assert matches[0].validated is True


def test_lowercase_pan_and_gstin():
    pan = "abcpe1234f"
    matches = scan(f"PAN: {pan}")
    assert [(m.type, m.text) for m in matches] == [("pan", pan)]
    assert f"PAN: {pan}"[matches[0].start:matches[0].end] == pan

    gstin = "27aapfu0939f1zv"
    gmatches = scan(f"GSTIN {gstin}")
    assert [(m.type, m.text, m.validated) for m in gmatches] == [("gstin", gstin, True)]


def test_invisible_chars_and_original_offsets():
    text = "ID: 2345\u200b 6789\u200c 0124 and २\ufeff३४५.६७८९.०१२४ end"
    matches = scan(text)
    assert len(matches) == 2
    for m in matches:
        assert m.type == "aadhaar"
        assert text[m.start:m.end] == m.text
    assert redact(text) == "ID: [AADHAAR] and [AADHAAR] end"


def test_devanagari_mobile():
    text = "Call +९१ ९८७६५ ४३२१० now"
    matches = scan(text)
    assert [(m.type, m.text) for m in matches] == [("mobile", "+९१ ९८७६५ ४३२१०")]
    assert redact(text) == "Call [MOBILE] now"


def test_non_goals_not_matched():
    assert scan("98765.43210") == []
    assert scan("ABCPE 1234 F") == []
    assert scan("abcd12345e") == []      # lowercase TAN
    assert scan("abc1234567") == []      # lowercase EPIC
    assert scan("a1234567") == []        # lowercase passport
    assert scan("mh12ab1234") == []      # lowercase vehicle plate


def test_normalize_false_matches_0_1_1_behavior():
    samples = [
        "2345.6789.0124",
        "२३४५ ६७८९ ०१२४",
        "abcpe1234f",
        "27aapfu0939f1zv",
        "2345\u200b 6789 0124",
    ]
    for s in samples:
        assert scan(s, normalize=False) == []
        assert redact(s, normalize=False) == s
