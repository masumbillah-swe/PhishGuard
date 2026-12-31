import re
import socket
import ipaddress
import tldextract

from urllib.parse import urlparse


def extract_features(url):

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    extracted = tldextract.extract(
        url,
        include_psl_private_domains=True
    )

    domain = parsed.hostname or ""

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    domain_length = len(domain)

    tld_length = len(extracted.suffix)

    subdomain_count = (
        len(extracted.subdomain.split("."))
        if extracted.subdomain else 0
    )

    url_length = len(url)

    letters = sum(c.isalpha() for c in url)
    digits = sum(c.isdigit() for c in url)

    special_chars = sum(
        not c.isalnum() for c in url
    )

    features = {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": subdomain_count,
        "HasObfuscation": int("%" in url),
        "NoOfObfuscatedChar": len(
            re.findall(r"%[0-9a-fA-F]{2}", url)
        ),
        "ObfuscationRatio": (
            len(re.findall(r"%[0-9a-fA-F]{2}", url))
            / url_length
        ),
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letters / url_length,
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": digits / url_length,
        "NoOfEqualsInURL": url.count("="),
        "NoOfQMarkInURL": url.count("?"),
        "NoOfAmpersandInURL": url.count("&"),
        "NoOfOtherSpecialCharsInURL": special_chars,
        "SpacialCharRatioInURL": special_chars / url_length,
        "IsHTTPS": int(parsed.scheme == "https")
    }

    return features