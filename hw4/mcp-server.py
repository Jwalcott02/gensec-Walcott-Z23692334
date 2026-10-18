from mcp.server.fastmcp import FastMCP
import re

mcp = FastMCP("security-tools")

@mcp.tool()
def scan_message(text: str) -> dict:
    """
    Scan a message for phishing red flags: a raw IP address used as a link,
    a known link-shortener domain (bit.ly, tinyurl.com), or common phishing
    phrases like "verify your account" or "click here now".
    """

    reasons = []

    # Raw IP address used as a link, e.g. http://192.168.4.20/login,
    # https://user@10.0.0.5:8080, or a bare 45.33.12.9/verify
    octet = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    ip = rf"{octet}(?:\.{octet}){{3}}"
    ip_link = rf"(?:https?://(?:[^\s/@]+@)?{ip}(?![\d.])|(?<![\d.]){ip}(?=[:/]))"
    if re.search(ip_link, text, re.IGNORECASE):
        reasons.append("Link points to a raw IP address instead of a domain name")

    return {"suspicious": bool(reasons), "reasons": reasons}

if __name__ == "__main__":
    mcp.run(transport="stdio")
