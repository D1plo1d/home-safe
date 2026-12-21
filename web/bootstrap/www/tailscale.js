// Tailscale's control server, which this page gives a device when its owner
// turns on access from anywhere. The key is the server's public key (hex);
// the Pages build writes it here from https://controlplane.tailscale.com/key
// (.github/workflows/pages.yml). Without a key the page does not offer
// Tailscale.
export const CONTROL = { host: "controlplane.tailscale.com", port: 80, key: "" };
