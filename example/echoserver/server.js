const http = require('http');
const PORT = process.env.PORT || 8080;

http.createServer((req, res) => {
  // Forward all request headers as response headers
  for (const [key, value] of Object.entries(req.headers)) {
    try { res.setHeader(key, value); } catch (_) {}
  }
  res.setHeader('Content-Type', 'application/json');
  res.writeHead(200);
  res.end(JSON.stringify({
    method: req.method,
    url: req.url,
    headers: req.headers,
  }));
}).listen(PORT, () => console.log(`Echo server on :${PORT}`));
