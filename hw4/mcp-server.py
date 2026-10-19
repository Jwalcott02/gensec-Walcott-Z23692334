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
    
    SHORTER_DOMAINS = ["bit.ly","tinyurl.com","t.ly","is.gd","t.co","rebrand.ly","goo.su","qrco.de"]
    for domain in SHORTER_DOMAINS:
        if domain in text.lower():
            reasons.append(f"Message contains a link-shortening domain ({domain})") 
    

    return {"suspicious": bool(reasons), "reasons": reasons}



@mcp.tool()
def record_violation(user_id):
   
    pass 

@mcp.tool()
def get_violation_count(user_id):
    pass

@mcp.tool()
def check_rate_limit(user_id):
    """spam burst detector that tracks timestamps per user such as 10 messages per second"""
    pass

@mcp.tool()
def delete_message(channel_id, message_id):
    """Call the Discord REST API to remove a flagged message"""
    pass

@mcp.tool()
def timeout_member(guild_id, user_id, duration_seconds):
    pass





if __name__ == "__main__":
    mcp.run(transport="stdio")