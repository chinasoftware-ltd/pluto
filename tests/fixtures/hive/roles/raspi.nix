{ lib, ... }:
{
  nixpkgs.hostPlatform = "aarch64-linux";
  deployment = {
    buildOnTarget = lib.mkDefault true;
    tags = [ "raspi" "arm64" ];
    magicRollback.activateTimeoutSecs = lib.mkDefault 180;
  };
}
