from mcp.server.fastmcp import FastMCP
import re
import sqlite3
from pathlib import Path
from datetime import datetime


mcp = FastMCP("security-tools")

message_history = {}
DB_PATH = Path(__file__).parent / "violations.db"
WINDOW_SECONDS = 10
THRESHOLD = 10

def init_db():
    """Create violations.db (if needed) with a violations table, and return the connection."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS violations (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id   TEXT NOT NULL,
            timestamp TEXT NOT NULL DEFAULT (datetime('now')),
            reason    TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn

init_db().close()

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


    PHISHING_PHRASES = ["verify your account", "click here now", "claim your prize","immediate action required"]
    for phrase in PHISHING_PHRASES:
        if phrase in text.lower():
            reasons.append(f"Message contains a common phishing phrase ({phrase})")
    

    return {"suspicious": bool(reasons), "reasons": reasons}



@mcp.tool()
def record_violation(user_id : str, reason: str) -> dict:

    """
Record a strike against a user for a flagged message.

Args:
    user_id: the Discord user ID of the person who sent the flagged message
    reason: why they were flagged (e.g. a reason string from scan_message)

Returns:
    A dict confirming the violation was recorded, with its row ID.
"""
   
   
   
    conn = sqlite3.connect(DB_PATH) #the open connection to the file
    cursor = conn.cursor() #an object for running commands on that connection
    cursor.execute("INSERT INTO violations (user_id, reason) VALUES (?,?)",(user_id, reason)) #runs the sql
    conn.commit() #save the changes to disk
    new_id = cursor.lastrowid
    conn.close()
    return {"recorded": True, "message": f"Violation #{new_id} recorded for user {user_id}"}
    
    
   
    

@mcp.tool()
def get_violation_count(user_id) -> dict:
    """
    Grabs the violation count from a user

    Args:
        user_id : The discord user ID of the person

    Returns:
            A dict displaying the user and their amount of violations
    """
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM violations WHERE user_id = ?", (user_id,))
    result = cursor.fetchone() # gets the tuple
    count = result[0] #pulls the number out of the tuple
    conn.close()
    return {"user_id": user_id, "violation_count": count}


@mcp.tool()
def check_rate_limit(user_id : str ) -> dict:
    """spam burst detector that tracks timestamps per user such as 10 messages within a 10 second window

    Args:
        user_id: The discord user ID of the user

    Returns:
        A dict displaying that displays boolean values whether the user is spam bursting messages and the count 
    """
    now = datetime.now()
    if user_id not in message_history:
        message_history[user_id] = []
    message_history[user_id].append(now)
    recent = [t for t in message_history[user_id] if (now -t).total_seconds() <= WINDOW_SECONDS]
    message_history[user_id] = recent
    if len(recent) >= THRESHOLD:
        return {"rate_limited": True, "message_count": len(recent), "window_seconds": WINDOW_SECONDS, "message": f"User {user_id} sent {len(recent)} messages in the last {WINDOW_SECONDS} seconds"}
    else:
        return {"rate_limited": False, "message_count" : len(recent), "window_seconds": WINDOW_SECONDS}



@mcp.tool()
def delete_message(channel_id, message_id):
    """Call the Discord REST API to remove a flagged message"""
    pass

@mcp.tool()
def timeout_member(guild_id, user_id, duration_seconds):
    pass





if __name__ == "__main__":
    mcp.run(transport="stdio")