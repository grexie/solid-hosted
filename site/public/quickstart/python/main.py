async def handle_request() -> str:
    custom = getenv("GREETING")
    if len(custom) > 0:
        return custom + "\n"
    return "Hello from Solid!\n"
