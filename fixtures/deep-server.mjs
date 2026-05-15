import http from "node:http";

const html = `<!doctype html>
<html>
  <head><title>Deep Fixture</title></head>
  <body>
    <h1>Deep Fixture</h1>
    <script>
      localStorage.setItem('pubflow_session_id', 'fixture-session-id-1234567890');
      sessionStorage.setItem('access_token', 'fixture-access-token-1234567890');
      fetch('/api/profile?include_keys=true', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ role: 'admin', tenant_id: 'tenant_123' })
      });
    </script>
  </body>
</html>`;

const server = http.createServer((req, res) => {
  if (req.url?.startsWith("/api/profile")) {
    res.setHeader("content-type", "application/json");
    res.setHeader("access-control-allow-origin", "*");
    res.end(JSON.stringify({ user: { id: "user_1", password: "real-password-value", secret: "sk_test_1234567890abcdefghijkl" } }));
    return;
  }

  res.setHeader("content-type", "text/html");
  res.end(html);
});

server.listen(3199, "127.0.0.1", () => {
  console.log("frontguard-fixture-server=http://127.0.0.1:3199");
});
