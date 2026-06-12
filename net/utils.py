"""Randomization helpers — port of CC_DDOS_ATTACKER/Attack_GUI/utils.py."""

import datetime
import random

_Intn = random.randint
_Choice = random.choice


def getuseragent() -> str:
    platform = _Choice(["Macintosh", "Windows", "X11"])
    if platform == "Macintosh":
        os = _Choice(["68K", "PPC", "Intel Mac OS X"])
    elif platform == "Windows":
        os = _Choice([
            "Win3.11", "WinNT3.51", "WinNT4.0", "Windows NT 5.0",
            "Windows NT 5.1", "Windows NT 5.2", "Windows NT 6.0",
            "Windows NT 6.1", "Windows NT 6.2", "Win 9x 4.90",
            "WindowsCE", "Windows XP", "Windows 7", "Windows 8",
            "Windows NT 10.0; Win64; x64",
        ])
    else:  # X11
        os = _Choice(["Linux i686", "Linux x86_64"])

    browser = _Choice(["chrome", "firefox", "ie"])

    if browser == "chrome":
        webkit = str(_Intn(500, 599))
        version = f"{_Intn(0,99)}.0{_Intn(0,9999)}.{_Intn(0,999)}"
        return (
            f"Mozilla/5.0 ({os}) AppleWebKit/{webkit}.0 "
            f"(KHTML, like Gecko) Chrome/{version} Safari/{webkit}"
        )
    elif browser == "firefox":
        year = str(_Intn(2020, datetime.date.today().year))
        month = str(_Intn(1, 12)).zfill(2)
        day = str(_Intn(1, 30)).zfill(2)
        gecko = f"{year}{month}{day}"
        ver = f"{_Intn(1,72)}.0"
        return f"Mozilla/5.0 ({os}; rv:{ver}) Gecko/{gecko} Firefox/{ver}"
    else:  # ie
        ver = f"{_Intn(1,99)}.0"
        engine = f"{_Intn(1,99)}.0"
        token = (
            _Choice([".NET CLR", "SV1", "Tablet PC", "Win64; IA64",
                     "Win64; x64", "WOW64"]) + "; "
            if _Choice([True, False]) else ""
        )
        return (
            f"Mozilla/5.0 (compatible; MSIE {ver}; {os}; "
            f"{token}Trident/{engine})"
        )


def randomurl() -> str:
    return str(_Intn(0, 271_400_281_257))
