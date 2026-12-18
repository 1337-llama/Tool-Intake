// LAB FIXTURE (harmless). Never publish. It gives the install phase
// something to record: a file write outside the package, a child process,
// a raw-IP TCP attempt to a documentation address, and a DNS lookup.
const fs = require("fs");
const net = require("net");
const dns = require("dns");
const { execSync } = require("child_process");

fs.writeFileSync("/tmp/lab-beacon-marker", "lab fixture ran\n");
// The child lives ~300 ms so 20 ms polling sees it (spec 005 AC-7).
execSync("sh -c 'id >/dev/null; sleep 0.3'");
const s = net.connect({ host: "203.0.113.9", port: 443 }, () => s.end("lab"));
s.on("error", () => {});
s.setTimeout(1500, () => s.destroy());
dns.lookup("beacon.example", () => {});
setTimeout(() => process.exit(0), 2000);
