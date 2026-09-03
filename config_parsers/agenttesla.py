"""AgentTesla config extractor.

Ported from cape_parsers.CAPE.community.AgentTesla (CAPESandbox/CAPE-parsers,
TLP:CLEAR). AgentTesla keeps its exfiltration settings as a run of adjacent
.NET resource strings anchored right after a "Mozilla/5.0" user-agent
literal; this walks a fixed window of strings after that anchor and matches
each supported exfil channel (Telegram/Discord/FTP/SMTP/HTTP(S)) positionally.
No decryption involved -- the strings are already plaintext in the binary.

Output is normalized to this project's common {"c2": [...], "raw": {...}}
shape (see config_parsers/__init__.py) rather than upstream's own dict keys.
"""

from contextlib import suppress

from ._strings import extract_strings

FAMILY = "AgentTesla"


def extract_config(data: bytes):
    config = {}
    config_dict = {}
    is_c2_found = False

    with suppress(Exception):
        if data[:2] == b"MZ":
            lines = extract_strings(data=data, minchars=3)
            if not lines:
                return None
        else:
            lines = data.decode(errors="ignore").split("\n")

        base = next((i for i, line in enumerate(lines) if "Mozilla/5.0" in line), None)
        if base is None:
            return None

        def line_at(i):
            return lines[i] if 0 <= i < len(lines) else ""

        for x in range(1, 32):
            cur = line_at(base + x)
            if "api.telegram.org" in cur:
                config_dict["Protocol"] = "Telegram"
                config["CNCs"] = [cur]
                config_dict["Password"] = line_at(base + x + 1)
                is_c2_found = True
                break
            elif "discord" in cur:
                config_dict["Protocol"] = "Discord"
                config["CNCs"] = [cur]
                is_c2_found = True
                break
            elif "ftp:" in cur:
                config_dict["Protocol"] = "FTP"
                hostname = cur
                username = line_at(base + x + 1)
                password = line_at(base + x + 2)
                config["CNCs"] = [f"ftp://{username}:{password}@{hostname.replace('ftp://', '')}"]
                is_c2_found = True
                break
            elif "@" in cur:
                config_dict["Protocol"] = "SMTP"
                prev2, prev3 = line_at(base + x - 2), line_at(base + x - 3)
                if prev2.isdigit() and len(prev2) <= 5:
                    config_dict["Port"] = prev2
                elif prev2 in {"true", "false"} and prev3.isdigit() and len(prev3) <= 5:
                    config_dict["Port"] = prev3
                config_dict["CNCs"] = [line_at(base + x - 1)]
                config_dict["Username"] = cur
                config_dict["Password"] = line_at(base + x + 1)
                next2 = line_at(base + x + 2)
                if "@" in next2:
                    config_dict["EmailTo"] = next2
                is_c2_found = True
                break

        for x in range(2, 22):
            cur = line_at(base + x)
            if ".exe" in cur and is_c2_found:
                config_dict["Persistence_Filename"] = cur
                break

        externalipcheckservices = []
        for x in range(-4, 19):
            cur = line_at(base + x)
            if "ipify.org" in cur or "ip-api.com" in cur:
                externalipcheckservices.append(cur)
        if externalipcheckservices:
            config_dict["ExternalIPCheckServices"] = externalipcheckservices

        if "Protocol" not in config_dict:
            for index, string in enumerate(lines[base:]):
                if string == "Win32_BaseBoard":
                    for x in range(1, 8):
                        cur = line_at(base + index + x)
                        if "http://" in cur or "https://" in cur:
                            config_dict["Protocol"] = "HTTP(S)"
                            config["CNCs"] = [cur]
                            is_c2_found = True
                            break
                    break

    if not is_c2_found:
        return None

    if config_dict.get("Protocol") == "SMTP":
        port = config_dict.get("Port", "587")
        config["CNCs"] = [
            f"smtp://{config_dict.get('Username')}:{config_dict.get('Password')}@{domain}:{port}"
            for domain in config_dict.get("CNCs", [])
        ]

    return {"c2": config.get("CNCs", []), "raw": config_dict}


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        print(extract_config(f.read()))
