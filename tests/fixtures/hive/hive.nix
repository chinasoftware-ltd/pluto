{
  meta = {
    name = "office-edge";
    builder = {
      x86_64-linux = "ssh://builder-x86.vpn.internal";
      aarch64-linux = "ssh://builder-arm.vpn.internal";
    };
    attic = {
      endpoint = "https://attic.vpn.internal";
      cache = "fleet";
      publicKey = "fleet:ABC123DEF456=";
    };
    rollout = {
      concurrency = 8;
      canaryMaxFailures = 0;
      waveMaxFailures = 1;
    };
  };

  defaults = { lib, ... }: {
    system.stateVersion = "25.05";
    fileSystems."/" = {
      device = "/dev/null";
      fsType = "ext4";
    };
    boot.loader.grub.enable = false;
    nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
  };

  raspi-01 = { ... }: {
    imports = [ ./roles/raspi.nix ./hosts/raspi-01.nix ];
    deployment = {
      host = "raspi-01.vpn.internal";
      wave = 0;
      tags = [ "canary" ];
    };
  };

  nuc-01 = { ... }: {
    imports = [ ./roles/nuc.nix ./roles/api-service.nix ./hosts/nuc-01.nix ];
    deployment = {
      host = "nuc-01.vpn.internal";
      wave = 0;
      tags = [ "canary" ];
    };
  };

  vm-01 = import ./hosts/vm-01.nix;
}
