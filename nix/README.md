# NixOS

Add Shellbrake to your flake inputs.

```nix
inputs.shellbrake = {
  url = "github:frangkli/shellbrake";
  flake = false;
};
```

Pass `shellbrake` to your NixOS module through `specialArgs`.

```nix
{ pkgs, shellbrake, ... }:
{
  environment.systemPackages = [
    (pkgs.callPackage "${shellbrake}/nix/package.nix" { src = shellbrake; })
  ];
}
```

Switch, then verify `/run/current-system/sw/bin/shellbrake --version`. Use `/run/current-system/sw/bin/shellbrake hook` in the [hook settings](../README.md#install).

The flake lock pins the Git revision. The package builds with your nixpkgs compiler and Shellbrake’s `Cargo.lock`. To update, run `nix flake update shellbrake` and review the lockfile diff.
