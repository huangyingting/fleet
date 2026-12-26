-- POST a streamed chat completion (llm.json) to the LLM site.
wrk.method = "POST"
wrk.headers["Content-Type"] = "application/json"
wrk.headers["Host"] = "llm.test"
wrk.headers["Authorization"] = "Bearer " .. os.getenv("WAFI_PROFILE_KEY")
local f = io.open(os.getenv("WAFI_PROFILE_DIR") .. "/llm.json", "r"); wrk.body = f:read("*a"); f:close()
wrk.path = "/v1/chat/completions"
