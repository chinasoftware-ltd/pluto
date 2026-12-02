{ ... }:
{
  nixpkgs.hostPlatform = "x86_64-linux";
  deployment.tags = [ "nuc" "x86" ];
}
