import { createServer } from "node:http";

createServer((_request, response) => {
  response.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  response.end("Wire loopback traffic sample\n".repeat(32));
}).listen(8765, "127.0.0.1", () => {
  console.log("Local traffic endpoint: http://127.0.0.1:8765");
});
