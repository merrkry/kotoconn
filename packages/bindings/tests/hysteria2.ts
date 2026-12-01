import { domain, hysteria2_inbound, hysteria2_outbound, ip } from "../src/index.js";

hysteria2_outbound({
  server: domain("proxy.example", 443),
  password: "password",
});

hysteria2_inbound({
  listen: { address: ip("127.0.0.1"), port: 443 },
  password: "password",
  certificate: "certificate PEM",
  private_key: "private key PEM",
});
