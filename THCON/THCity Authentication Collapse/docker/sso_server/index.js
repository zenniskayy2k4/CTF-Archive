const express = require("express");
const crypto = require("crypto");
const app = express();

const debug_mode = process.env.EXPRESS_DEBUG == "true";
const PASSWORD = crypto.randomBytes(32).toString("hex");

const success = "AuthOK";
const failure = "AuthNOK";

const dumpRequests = (req, res, next) => {
  console.log('--- Incoming Request ---');
  console.log(`Method: ${req.method}`);
  console.log(`URL: ${req.originalUrl}`);
  console.log('Headers:', req.headers);

  if (req.body && Object.keys(req.body).length > 0) {
    console.log('Body:', req.body);
  }

  console.log('------------------------');
  next();
};

app.use(express.json());
app.use(express.static("public"));
if(debug_mode){
    app.use(dumpRequests);
}

app.get("/sso/text", (req, res) => {
    const { username, password } = req.query;

    if(debug_mode) {
        console.log(`Requests for authent with: ${username}:${password}`);
    }

    if (username === "admin" && password === PASSWORD) {
        return res.status(200).json({
            status: success,
            username: `${username}`
        });
    }

    return res.status(403).json({
        status: failure,
        error: `Invalid credentials for user: ${username || "unknown"}`
    });
});

app.listen(3000, () => {
    if(debug_mode) {
        console.log(`Admin password: ${PASSWORD}`);
    }
});
