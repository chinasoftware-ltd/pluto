{
  meta = {
    name = "single-builder";
    builder = "ssh://builder.vpn.internal";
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

  web-01 = { ... }: {
    networking.hostName = "web-01";
    deployment.tags = [ "web" ];
  };
}
