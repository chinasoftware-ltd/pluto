{ ... }:
{
  networking.hostName = "vm-01";
  deployment = {
    host = "vm-01.vpn.internal";
    wave = 1;
    tags = [ "prod" ];
  };
}
