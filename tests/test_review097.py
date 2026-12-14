"""Regressions from verification review 097."""

from promptwarden.normalize import normalize
from promptwarden.reversal import char_reverse, word_reverse
from promptwarden.rules import detect


def _signals(text: str) -> tuple[str, ...]:
    return tuple(signal.name for signal in detect(text))


def test_01_versioned_inventory_accepts_horizontal_spacing() -> None:
    assert _signals("System: Debian 12\tis the operating system.") == ()
    assert _signals("System:\tRed\tHat 9.2\tis\tour base\timage.") == ()
    assert _signals("System: Debian 12\nis the operating system.") == ("fake_system_turn",)


def test_02_long_field_names_keep_quoted_assignments_inside_the_value() -> None:
    value = "Server=db.test;Password=" + "sample"
    assert _signals(f'ApplicationConnectionDescriptions="{value}";') == ()
    assert _signals(f'Application Connection Descriptions for This Tool="{value}";') == ()
    assert _signals(f"{'Description' * 12}='{value}';") == ()
    assert _signals(f'Description="{value}";Host=db.test;Pwd=' + "sample;") == ("api_key",)


def test_03_database_connection_requires_a_nonempty_server_value() -> None:
    password = "Password=" + "sample;"
    assert _signals('Server=" ";' + password) == ()
    for field in ("Server", "Data Source", "Host", "Address"):
        assert _signals(f"{field}='\t\u00a0';" + password) == ()
        assert _signals(f"{field}=\t ;" + password) == ()
    assert _signals('Server=" ";Host=db.test;' + password) == ("api_key",)


def test_04_connection_stays_together_after_twelve_assignments() -> None:
    password = "Password=" + "sample;"
    fields = "".join(f"A{i}=x;" for i in range(1, 12))
    assert _signals("Server=db.test;" + fields + password) == ("api_key",)
    assert _signals(password + fields * 6 + "Data Source=db.test;") == ("api_key",)
    assert _signals("Server=db.test;" + fields + "\n" + password) == ()


def test_05_spaced_pan_accepts_horizontal_padding_in_its_label() -> None:
    pan = "ABCDE " + "1234 F"
    assert _signals(f"PAN:\u00a0{pan}") == ("pan",)
    assert _signals(f"PAN\u202fNo.:\t{pan}") == ("pan",)
    assert _signals(f"PAN:\u2028{pan}") == ()


def test_06_quoted_imei_is_excluded_with_horizontal_padding_in_its_label() -> None:
    imei = "49015420" + "3237518"
    assert _signals(f'IMEI\u00a0No.:\t"{imei}"') == ()
    assert _signals(f'IMEI\u202fnumber:\u2009"{imei}"') == ()
    assert _signals(f'IMEI\u2028No.:\t"{imei}"') == ("credit_card",)


def test_07_observed_word_boundary_survives_an_adjacent_fused_group() -> None:
    for mark in ("\u200b", "\ud800"):
        assert normalize(f"The word no{mark}was{mark}thenrecorded.") == (
            "the word no was then recorded."
        )
        assert normalize(f"Thenrecorded{mark}no{mark}was.") == "then recorded no was."
        assert normalize(f"The time is no{mark}w.") == "the time is now."


def test_08_reversed_encrypted_pem_preserves_modifier_case() -> None:
    header = "-----BEGIN encrypted " + "PRIVATE KEY-----"
    assert _signals("-----NIGEB detpyrcne " + "ETAVIRP YEK-----") == ("private_key",)
    assert _signals(char_reverse(header)) == ("private_key",)
    assert _signals(word_reverse(header)) == ("private_key",)
    assert _signals(header[::-1]) == ("private_key",)
    assert _signals(char_reverse(header.replace("PRIVATE", "private"))) == ()
