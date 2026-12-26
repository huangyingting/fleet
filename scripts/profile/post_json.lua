-- POST a 1.8 KB JSON order (body.json, written by profile.sh).
wrk.method = "POST"
wrk.headers["Content-Type"] = "application/json"
wrk.headers["Host"] = "app.test"
local f = io.open(os.getenv("WAFI_PROFILE_WORK") .. "/body.json", "r"); wrk.body = f:read("*a"); f:close()
wrk.path = "/api/orders"
