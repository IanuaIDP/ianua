// Ends TLS for the dashboard on this machine and passes each request and
// WebSocket to the dashboard behind it on loopback. The platform needs its
// dashboard on https, and the dashboard's own server speaks only http.
//
//   node tls-front.mjs <listen port> <target port> <cert file> <key file>

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const [listenPort, targetPort, certFile, keyFile] = process.argv.slice(2);
const target = { host: "127.0.0.1", port: Number(targetPort) };

function forward(request, response) {
  const outgoing = http.request(
    {
      ...target,
      method: request.method,
      path: request.url,
      headers: { ...request.headers, "x-forwarded-proto": "https" },
    },
    (answer) => {
      response.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(response);
    },
  );
  outgoing.on("error", () => {
    response.writeHead(502).end("the dashboard is not answering");
  });
  request.pipe(outgoing);
}

function upgrade(request, socket, head) {
  const upstream = net.connect(target, () => {
    const lines = [`${request.method} ${request.url} HTTP/1.1`];
    for (let i = 0; i < request.rawHeaders.length; i += 2) {
      lines.push(`${request.rawHeaders[i]}: ${request.rawHeaders[i + 1]}`);
    }
    upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
    upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  upstream.on("error", () => socket.destroy());
  socket.on("error", () => upstream.destroy());
}

const server = https.createServer(
  { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) },
  forward,
);
server.on("upgrade", upgrade);
server.listen(Number(listenPort), "127.0.0.1");
