{ lib, ... }:
{
  nixpkgs.hostPlatform = "aarch64-linux";
  pluto = {
    buildOnTarget = lib.mkDefault true;
    tags = [ "raspi" "arm64" ];
    magicRollback.confirmTimeoutSecs = lib.mkDefault 120;
  };
}
