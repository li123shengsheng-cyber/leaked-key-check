// HEALTHY example — public addresses and labelled public test vectors only.
// A public wallet address is safe to share. A private key never is.
const publicWallet = {
  ethAddress: "0x1621ff1e88c39f4d99faa78adcc7d09f6b695e86",
  solAddress: "4Morii9NjDsp1e5MaRpXdc4D1bH7dn3xM5SrZBuij3Sw"
};
// Canonical public test vectors (BIP-39 / local dev chains) — not leaks:
// mnemonic test vector: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
// hardhat account #0 test key is documented publicly and controls no real funds.
const note = "Private keys live in the hardware wallet. They are never written to files.";
