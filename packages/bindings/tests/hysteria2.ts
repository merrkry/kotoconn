import { domain, hysteria2Inbound, hysteria2Outbound, ip } from "../src/index.js";

hysteria2Outbound({
  server: domain("proxy.example", 443),
  password: "password",
});

hysteria2Inbound({
  listen: { address: ip("127.0.0.1"), port: 443 },
  password: "password",
  tls: {
    certificate: "certificate PEM",
    privateKey: "private key PEM",
  },
});
