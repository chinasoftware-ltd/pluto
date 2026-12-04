{ config, lib, ... }:
let
  inherit (lib) mkOption mkIf types;
  cfg = config.deployment;

  checkSubmodule = types.submodule {
    options = {
      type = mkOption {
        type = types.enum [ "http" "tcp" "systemd" "command" ];
      };
      origin = mkOption {
        type = types.enum [ "local" "remote" ];
        default = "remote";
      };
      target = mkOption {
        type = types.str;
      };
      expectStatus = mkOption {
        type = types.int;
        default = 200;
      };
      timeoutSecs = mkOption {
        type = types.int;
        default = 10;
      };
      retries = mkOption {
        type = types.int;
        default = 3;
      };
    };
  };
in
{
  options.deployment = {
    enable = mkOption {
      type = types.bool;
      default = true;
    };
    host = mkOption {
      type = types.str;
      default = config.networking.hostName;
      defaultText = lib.literalExpression "config.networking.hostName";
    };
    user = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    port = mkOption {
      type = types.nullOr types.port;
      default = null;
    };
    proxyJump = mkOption {
      type = types.nullOr types.str;
      default = null;
    };
    sshOpts = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    tags = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    wave = mkOption {
      type = types.int;
      default = 1;
    };

    buildLocal = mkOption {
      type = types.nullOr types.bool;
      default = null;
      description = "Build locally on the operator machine and copy closures directly over SSH";
    };

    buildOnTarget = mkOption {
      type = types.bool;
      default = false;
      description = "Skip remote builder and cache, copy derivations and build natively on host";
    };

    attic = {
      substituter = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      publicKey = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
    };

    magicRollback = {
      enable = mkOption {
        type = types.bool;
        default = true;
      };
      activateTimeoutSecs = mkOption {
        type = types.ints.positive;
        default = 120;
      };
      soakSecs = mkOption {
        type = types.ints.unsigned;
        default = 10;
      };
    };

    watchUnits = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    checks = mkOption {
      type = types.attrsOf checkSubmodule;
      default = { };
    };
    audit = {
      ignore = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
    };
  };

  config = mkIf (cfg.attic.substituter != null) {
    nix.settings = {
      extra-substituters = [ cfg.attic.substituter ];
      extra-trusted-public-keys = lib.optional (cfg.attic.publicKey != null) cfg.attic.publicKey;
    };
  };
}
