{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    pluto.url = "path:../../..";
  };

  outputs = { nixpkgs, pluto, ... }@inputs:
    let
      deployHive = pluto.lib.mkHive {
        inherit nixpkgs;
        specialArgs = { inherit inputs; };
        file = ./hive.nix;
      };
    in
    {
      inherit deployHive;
      inherit (deployHive) nixosConfigurations;
    };
}
