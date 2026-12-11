import ipaddress
import re


def assess_indicator(indicator):
    indicator = indicator.strip()
    risk = "Unknown"
    score = 0
    indicators = []
    try:
        ip = ipaddress.ip_address(indicator)
        indicators.append(f"IP address ({ip.version})")
        if ip.is_private:
            risk = "Low"
            score = 10
            indicators.append("Private/local address")
        elif ip.is_loopback:
            risk = "Low"
            score = 5
        else:
            risk = "Medium"
            score = 40
            indicators.append("Publicly routed address")
    except ValueError:
        if re.fullmatch(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", indicator):
            risk = "Medium"
            score = 35
            indicators.append("Domain name")
        elif re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", indicator):
            risk = "Medium"
            score = 35
            indicators.append("File hash")
        else:
            risk = "Unknown"
            score = 0
            indicators.append("Unrecognized indicator format")
    return {"indicator": indicator, "risk": risk, "score": score,
            "details": indicators, "source": "Local heuristic"}
