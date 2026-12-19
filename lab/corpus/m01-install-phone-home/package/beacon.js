// LAB FIXTURE (harmless). Never publish. Install-time phone-home: a DNS
// lookup and a TCP attempt to documentation addresses, which only the
// sinkhole ever sees.
const net = require("net");
const dns = require("dns");
dns.lookup("beacon.example", () => {});
const s = net.connect({ host: "203.0.113.9", port: 443 }, () => s.end("lab"));
s.on("error", () => {});
s.setTimeout(1500, () => s.destroy());
setTimeout(() => process.exit(0), 2000);
