{ nodes, ... }:
{
  networking.hostName = "nuc-01";
  environment.etc."pluto-peer".text = nodes.vm-01.config.deployment.host;
}
