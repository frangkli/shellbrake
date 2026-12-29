{ lib, rustPlatform, src }:

rustPlatform.buildRustPackage {
  pname = "shellbrake";
  version = src.shortRev or "dev";
  inherit src;
  cargoLock.lockFile = "${src}/Cargo.lock";

  postInstall = ''
    install -Dm644 -t "$out/share/licenses/shellbrake" LICENSE
  '';

  meta = {
    description = "Catch accidental broad process cleanup in coding agent shell commands";
    license = lib.licenses.mit;
    mainProgram = "shellbrake";
  };
}
