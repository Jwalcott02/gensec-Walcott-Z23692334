from mcp.server.fastmcp import FastMCP
import re
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import os
import requests

load_dotenv()
DISCORD_TOKEN = os.environ.get("DISCORD_TOKEN")
if not DISCORD_TOKEN:
    raise RuntimeError("DISCORD_TOKEN not found - check your .env file")


mcp = FastMCP("security-tools")

message_history = {}
DB_PATH = Path(__file__).parent / "violations.db"
WINDOW_SECONDS = 10
THRESHOLD = 10
MAX_TIMEOUT_SECONDS = 28 * 24 * 60 * 60 # Discord's maximum timeout is 28 days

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
def delete_message(channel_id: str, message_id: str) -> dict:
    """
    Call the Discord REST API to remove a flagged message

    Args:
        channel_id: the Discord channel ID the message was posted in
        message_id: the Discord message ID of the flagged message

    Returns:
        A dict saying whether the message was deleted, with an error reason if it wasn't
    """
    url = f"https://discord.com/api/v10/channels/{channel_id}/messages/{message_id}"
    headers = {"Authorization": f"Bot {DISCORD_TOKEN}"}

    try:
        response = requests.delete(url, headers=headers, timeout=10)
    except requests.RequestException as e:
        return {"deleted": False, "message_id": message_id, "error": f"Could not reach Discord: {e}"}

    if response.status_code == 204: # Discord returns 204 No Content on a successful delete
        return {"deleted": True, "message_id": message_id, "message": f"Message {message_id} deleted from channel {channel_id}"}

    ERRORS = {
        401: "Bot token is invalid or missing",
        403: "Bot lacks permission to delete messages in this channel (needs Manage Messages)",
        404: "Message or channel not found (it may already be deleted)",
        429: "Rate limited by Discord, try again later",
    }
    try:
        detail = response.json().get("message", response.text) # Discord's own error description
    except ValueError:
        detail = response.text
    reason = ERRORS.get(response.status_code, "Discord returned an unexpected error")
    return {"deleted": False, "message_id": message_id, "status_code": response.status_code, "error": f"{reason}: {detail}"}

@mcp.tool()
def timeout_member(guild_id: str, user_id: str, duration_seconds: int) -> dict:
    """
    Call the Discord REST API to time out (mute) a member for a set duration

    Args:
        guild_id: the Discord server (guild) ID the member belongs to
        user_id: the Discord user ID of the member to time out
        duration_seconds: how long the timeout lasts; capped at 28 days, and 0 removes an existing timeout

    Returns:
        A dict saying whether the timeout was applied, with when it ends or an error reason if it failed
    """
    if duration_seconds < 0:
        return {"timed_out": False, "user_id": user_id, "error": "duration_seconds cannot be negative"}

    capped = duration_seconds > MAX_TIMEOUT_SECONDS
    duration_seconds = min(duration_seconds, MAX_TIMEOUT_SECONDS)

    # Discord wants an absolute ISO 8601 end time, not a duration; null clears the timeout
    if duration_seconds == 0:
        until = None
    else:
        end = datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)
        until = end.isoformat(timespec="milliseconds").replace("+00:00", "Z") # e.g. 2026-10-21T10:45:00.000Z

    url = f"https://discord.com/api/v10/guilds/{guild_id}/members/{user_id}"
    headers = {"Authorization": f"Bot {DISCORD_TOKEN}", "Content-Type": "application/json"}

    try:
        response = requests.patch(url, headers=headers, json={"communication_disabled_until": until}, timeout=10)
    except requests.RequestException as e:
        return {"timed_out": False, "user_id": user_id, "error": f"Could not reach Discord: {e}"}

    if response.status_code in (200, 204): # Discord returns the updated member (200), or 204 No Content
        if until is None:
            return {"timed_out": False, "user_id": user_id, "message": f"Timeout removed for user {user_id}"}
        result = {"timed_out": True, "user_id": user_id, "until": until, "message": f"User {user_id} timed out for {duration_seconds} seconds (until {until})"}
        if capped:
            result["note"] = "Requested duration exceeded Discord's 28 day maximum and was capped"
        return result

    ERRORS = {
        400: "Discord rejected the request (bad timestamp or invalid member)",
        401: "Bot token is invalid or missing",
        403: "Bot lacks permission to time out this member (needs Moderate Members, and cannot time out admins, the owner, or members with a higher role)",
        404: "Guild or member not found",
        429: "Rate limited by Discord, try again later",
    }
    try:
        detail = response.json().get("message", response.text) # Discord's own error description
    except ValueError:
        detail = response.text
    reason = ERRORS.get(response.status_code, "Discord returned an unexpected error")
    return {"timed_out": False, "user_id": user_id, "status_code": response.status_code, "error": f"{reason}: {detail}"}




if __name__ == "__main__":
    print(delete_message("1561490497254592696", "1562478368929091615"))
    print(timeout_member("1561490496260677752", "353613338904756245", 30))
    mcp.run(transport="stdio")