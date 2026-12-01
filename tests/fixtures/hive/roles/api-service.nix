{ ... }:
{
  pluto.watchUnits = [ "my-api.service" ];
  pluto.checks.api-ready = {
    type = "http";
    origin = "remote";
    target = "http://127.0.0.1:8080/ready";
  };
}
