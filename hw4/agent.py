from fast_agent.core.fastagent import FastAgent

fast = FastAgent("Discord Agent")

@fast.agent(
    name="WatchDog-MCP",
    instruction="""
            You are a Discord moderation agent responsible for detecting and responding to phishing attempts and spam.

            For every new message you observe:
            1. Call scan_message on the message text.
            2. Call check_rate_limit for the sender.

            Decision policy:
            - If scan_message flags the message as suspicious, or check_rate_limit reports the user is rate-limited, treat it as a violation.
            - Before deciding how to respond, call get_violation_count for the user.
            - If their violation count is 1-3, delete the flagged message and record the violation only.
            - If their violation count is 4 or higher, also call timeout_member for 600 seconds.
            - Whenever you take an action, call record_violation with a clear reason describing what triggered it.
            - After taking action, post a brief message in the channel noting the action taken and the reason, without quoting the flagged content.
            - Do not take action on messages that scan_message and check_rate_limit both report as clean.
            """,
    servers=["security_tools", "discord"],
    model="claude-sonnet-4-5",
)

async def main():
    async with fast.run() as agent:
        while True:
            await agent.send("Check the channel with Channel ID: 1561490497254592696 for new messages and apply your moderation policy to any you have not already reviewed.")  # the check-and-moderate prompt
            await asyncio.sleep(30)  # poll interval in seconds

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
