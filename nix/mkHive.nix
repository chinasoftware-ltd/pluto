{ plutoModule }:
arg:
let
  isPath = builtins.isPath arg || builtins.isString arg;
  spec = if isPath then { file = arg; } else arg;
  rawHive = if spec ? file then import spec.file else spec.hive;

  rawMeta = rawHive.meta or { };
  defaults = rawHive.defaults or { };
  defaultNixpkgs = spec.nixpkgs or rawMeta.nixpkgs or null;
  baseSpecialArgs = (spec.specialArgs or { }) // (rawMeta.specialArgs or { });
  nodeNixpkgs = rawMeta.nodeNixpkgs or { };

  rawBuilder = rawMeta.builder or null;
  isValidBuilderEntry = b:
    builtins.isString b
    || (
      builtins.isAttrs b
      && b ? uri
      && builtins.isString b.uri
      && (!(b ? proxyJump) || b.proxyJump == null || builtins.isString b.proxyJump)
      && (!(b ? sshOpts) || (builtins.isList b.sshOpts && builtins.all builtins.isString b.sshOpts))
    );

  isValidBuilder =
    rawBuilder == null
    || isValidBuilderEntry rawBuilder
    || (
      builtins.isAttrs rawBuilder
      && !(rawBuilder ? uri)
      && builtins.all isValidBuilderEntry (builtins.attrValues rawBuilder)
    );

  validatedBuilder =
    if isValidBuilder then
      rawBuilder
    else
      throw "pluto.lib.mkHive: meta.builder must be null, a string, { uri, proxyJump?, sshOpts? }, or an attrset mapping system names to those";

  hiveMeta = {
    name = rawMeta.name or "default";
    builder = validatedBuilder;
    attic = rawMeta.attic or null;
    rollout = {
      concurrency = 16;
      canaryMaxFailures = 0;
      waveMaxFailures = 1;
    } // (rawMeta.rollout or { });
  };

  sourceFlake =
    if spec ? self && spec.self != null then
      spec.self
    else if baseSpecialArgs ? inputs && baseSpecialArgs.inputs ? self then
      baseSpecialArgs.inputs.self
    else
      null;

  configRevision =
    if sourceFlake == null then
      null
    else
      sourceFlake.rev or sourceFlake.dirtyRev or "dirty";

  atticAutoModule = { lib, ... }:
    lib.optionalAttrs (hiveMeta.attic != null) {
      pluto.attic = {
        substituter = lib.mkDefault "${hiveMeta.attic.endpoint}/${hiveMeta.attic.cache}";
        publicKey = lib.mkDefault (hiveMeta.attic.publicKey or null);
      };
    };

  revisionAutoModule = { lib, ... }:
    lib.optionalAttrs (configRevision != null) {
      system.configurationRevision = lib.mkDefault configRevision;
    };

  nodeNames = builtins.filter (n: n != "meta" && n != "defaults") (builtins.attrNames rawHive);

  nixosConfigurations = builtins.listToAttrs (map (name:
    let
      pkgsInput = nodeNixpkgs.${name} or defaultNixpkgs;
      checkedPkgs =
        if pkgsInput != null then
          pkgsInput
        else
          throw "pluto.lib.mkHive: no nixpkgs input provided for host '${name}'";
      nodeModule = rawHive.${name};
      hostDefaultModule = { lib, ... }: {
        pluto.host = lib.mkDefault name;
      };
    in
    {
      inherit name;
      value = checkedPkgs.lib.nixosSystem {
        specialArgs = baseSpecialArgs // {
          inherit name;
          nodes = nixosConfigurations;
        };
        modules = [
          plutoModule
          atticAutoModule
          revisionAutoModule
          hostDefaultModule
          defaults
          nodeModule
        ];
      };
    }
  ) nodeNames);

  nodeMeta = builtins.mapAttrs (_name: cfg:
    cfg.config.pluto // {
      system = cfg.config.nixpkgs.hostPlatform.system;
    }
  ) nixosConfigurations;

  jobs = builtins.mapAttrs (_name: cfg: cfg.config.system.build.toplevel) nixosConfigurations;
in
{
  meta = hiveMeta;
  inherit nodeMeta nixosConfigurations jobs;
}
