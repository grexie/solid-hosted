def handle_request
  custom = getenv("GREETING")
  if custom != ""
    return custom + "\n"
  end
  "Hello from Solid!\n"
end
