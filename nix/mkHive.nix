{ plutoModule }:
arg:
let
  isPath = builtins.isPath arg || builtins.isString arg;

  stripTrailingSlashes = s:
    let
      len = builtins.stringLength s;
    in
    if len > 0 && builtins.substring (len - 1) 1 s == "/" then
      stripTrailingSlashes (builtins.substring 0 (len - 1) s)
    else
      s;

  toList = x: if builtins.isList x then x else [ x ];

  hasExistingConfigs = builtins.isAttrs arg && arg ? nixosConfigurations;
  isWrapper = !hasExistingConfigs && builtins.isAttrs arg && (arg ? file || arg ? hive);
  spec =
    if isPath then
      { file = arg; }
    else if isWrapper || hasExistingConfigs then
      arg
    else if builtins.isAttrs arg then
      {
        hive = builtins.removeAttrs arg [ "nixpkgs" "self" "specialArgs" ];
      }
      // (if arg ? nixpkgs then { inherit (arg) nixpkgs; } else { })
      // (if arg ? self then { inherit (arg) self; } else { })
      // (if arg ? specialArgs then { inherit (arg) specialArgs; } else { })
    else
      throw "pluto.lib.mkHive: expected a path, a hive attrset, or { file / hive / nixosConfigurations }";

  callIfFunction = val:
    if !builtins.isFunction val then
      val
    else
      let
        fnArgs = builtins.functionArgs val;
        specInputs =
          if spec ? specialArgs && spec.specialArgs ? inputs then
            spec.specialArgs.inputs
          else
            { };
        available =
          specInputs
          // (spec.specialArgs or { })
          // (if spec ? nixpkgs then { inherit (spec) nixpkgs; } else { })
          // (if spec ? self then { inherit (spec) self; } else { });
        matched = builtins.intersectAttrs fnArgs available;
        missing = builtins.filter (k: !(matched ? ${k}) && !fnArgs.${k}) (builtins.attrNames fnArgs);
      in
      if fnArgs == { } then
        val available
      else if missing != [ ] then
        throw "pluto.lib.mkHive: hive file function requires argument(s) not provided: ${builtins.concatStringsSep ", " missing}"
      else
        val matched;

  rawHive =
    if hasExistingConfigs then
      { meta = spec.meta or { }; }
    else if spec ? file then
      callIfFunction (import spec.file)
    else
      callIfFunction spec.hive;

  rawMeta =
    if rawHive ? meta then
      if builtins.isAttrs rawHive.meta then
        rawHive.meta
      else
        throw "pluto.lib.mkHive: 'meta' must be an attribute set"
    else
      { };

  _validateTopLevel =
    if hasExistingConfigs then
      true
    else if rawHive ? default && !(rawHive ? defaults) then
      throw "pluto.lib.mkHive: unexpected top-level attribute 'default'; did you mean 'defaults'?"
    else
      let
        misplaced = builtins.filter (k: rawHive ? ${k}) [
          "builder"
          "attic"
          "rollout"
          "buildLocal"
          "audit"
          "nodeNixpkgs"
          "nodeSpecialArgs"
        ];
      in
      if misplaced != [ ] then
        throw "pluto.lib.mkHive: '${builtins.head misplaced}' must be placed inside 'meta', not at the top level"
      else
        true;

  defaults = rawHive.defaults or { };
  defaultNixpkgs = spec.nixpkgs or rawMeta.nixpkgs or null;
  baseSpecialArgs = (spec.specialArgs or { }) // (rawMeta.specialArgs or { });
  nodeNixpkgs = rawMeta.nodeNixpkgs or { };
  nodeSpecialArgs = rawMeta.nodeSpecialArgs or { };
  defaultSystem = rawMeta.system or null;

  rawHostFn = rawMeta.host or null;
  validatedHostFn =
    if rawHostFn == null || builtins.isFunction rawHostFn then
      rawHostFn
    else
      throw "pluto.lib.mkHive: meta.host must be null or a function (name: ... or { name, config, ... }: ...)";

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

  rawAttic = rawMeta.attic or null;
  validatedAttic =
    if rawAttic == null then
      null
    else if
      builtins.isAttrs rawAttic
      && rawAttic ? endpoint
      && builtins.isString rawAttic.endpoint
      && rawAttic ? cache
      && builtins.isString rawAttic.cache
      && (!(rawAttic ? publicKey) || rawAttic.publicKey == null || builtins.isString rawAttic.publicKey)
    then
      {
        endpoint = stripTrailingSlashes rawAttic.endpoint;
        cache = rawAttic.cache;
        publicKey = rawAttic.publicKey or null;
      }
    else
      throw "pluto.lib.mkHive: meta.attic must be null or { endpoint, cache, publicKey? }";

  rawBuildLocal = rawMeta.buildLocal or null;
  validatedBuildLocal =
    if rawBuildLocal == null || builtins.isBool rawBuildLocal then
      rawBuildLocal
    else
      throw "pluto.lib.mkHive: meta.buildLocal must be null or a boolean";

  normalizeIgnoreMap = field: raw:
    if raw == null then
      { }
    else if builtins.isList raw && builtins.all builtins.isString raw then
      builtins.listToAttrs (map (id: {
        name = id;
        value = { reason = null; expires = null; };
      }) raw)
    else if builtins.isAttrs raw then
      builtins.mapAttrs (id: entry:
        if builtins.isString entry then
          { reason = entry; expires = null; }
        else if
          builtins.isAttrs entry
          && (!(entry ? reason) || entry.reason == null || builtins.isString entry.reason)
          && (!(entry ? expires) || entry.expires == null || builtins.isString entry.expires)
        then
          {
            reason = entry.reason or null;
            expires = entry.expires or null;
          }
        else
          throw "pluto.lib.mkHive: meta.audit.${field}.${id} must be a string or { reason?, expires? }"
      ) raw
    else
      throw "pluto.lib.mkHive: meta.audit.${field} must be a list of strings or an attrset";

  rawAudit = rawMeta.audit or { };
  validatedAudit =
    if !builtins.isAttrs rawAudit then
      throw "pluto.lib.mkHive: meta.audit must be an attribute set"
    else
      let
        maxLock = rawAudit.maxLockAgeDays or 30;
        maxGen = rawAudit.maxGenerationAgeDays or 30;
      in
      if !builtins.isInt maxLock || maxLock < 0 then
        throw "pluto.lib.mkHive: meta.audit.maxLockAgeDays must be a non-negative integer"
      else if !builtins.isInt maxGen || maxGen < 0 then
        throw "pluto.lib.mkHive: meta.audit.maxGenerationAgeDays must be a non-negative integer"
      else
        {
          maxLockAgeDays = maxLock;
          maxGenerationAgeDays = maxGen;
          ignore = normalizeIgnoreMap "ignore" (rawAudit.ignore or null);
          ignoreCves = normalizeIgnoreMap "ignoreCves" (rawAudit.ignoreCves or null);
        };

  rawRollout = rawMeta.rollout or { };
  validatedRollout =
    if !builtins.isAttrs rawRollout then
      throw "pluto.lib.mkHive: meta.rollout must be an attribute set"
    else
      let
        unknownKeys = builtins.filter
          (k: !(builtins.elem k [ "concurrency" "canary" "maxFailures" ]))
          (builtins.attrNames rawRollout);
        concurrency = rawRollout.concurrency or 16;
        canary = rawRollout.canary or 1;
        maxFailures = rawRollout.maxFailures or 0;
      in
      if unknownKeys != [ ] then
        throw "pluto.lib.mkHive: unknown meta.rollout attribute(s): ${builtins.concatStringsSep ", " unknownKeys} (expected concurrency, canary, maxFailures)"
      else if !builtins.isInt concurrency || concurrency < 1 then
        throw "pluto.lib.mkHive: meta.rollout.concurrency must be a positive integer"
      else if !builtins.isInt canary || canary < 0 then
        throw "pluto.lib.mkHive: meta.rollout.canary must be a non-negative integer"
      else if maxFailures != null && (!builtins.isInt maxFailures || maxFailures < 0) then
        throw "pluto.lib.mkHive: meta.rollout.maxFailures must be null or a non-negative integer"
      else
        {
          inherit concurrency canary maxFailures;
        };

  hiveMeta = builtins.seq _validateTopLevel {
    name = rawMeta.name or "default";
    builder = validatedBuilder;
    attic = validatedAttic;
    buildLocal = validatedBuildLocal;
    audit = validatedAudit;
    rollout = validatedRollout;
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
      deployment.attic = {
        substituter = lib.mkDefault "${hiveMeta.attic.endpoint}/${hiveMeta.attic.cache}";
        publicKey = lib.mkDefault (hiveMeta.attic.publicKey or null);
      };
    };

  revisionAutoModule = { lib, ... }:
    lib.optionalAttrs (configRevision != null) {
      system.configurationRevision = lib.mkDefault configRevision;
    };

  defaultSystemModule = { lib, ... }:
    lib.optionalAttrs (defaultSystem != null) {
      nixpkgs.hostPlatform = lib.mkOverride 1050 defaultSystem;
    };

  makeHostDefaultModule = name: { lib, ... }: {
    deployment.host = lib.mkOverride 1200 name;
  };

  makeMetaHostModule = name: { config, lib, ... }:
    let
      fnArgs = builtins.functionArgs validatedHostFn;
      resolved =
        if fnArgs == { } then
          validatedHostFn name
        else
          validatedHostFn (builtins.intersectAttrs fnArgs {
            inherit name config lib;
            nodes = nixosConfigurations;
          });
    in
    {
      deployment.host = lib.mkIf (resolved != null) (lib.mkOverride 1100 resolved);
    };

  evalWithPkgs = name: pkgsInput: hostSpecialArgs: hostModules:
    if builtins.isAttrs pkgsInput && pkgsInput ? lib && pkgsInput.lib ? nixosSystem then
      pkgsInput.lib.nixosSystem {
        specialArgs = hostSpecialArgs;
        modules = hostModules;
      }
    else if builtins.isAttrs pkgsInput && pkgsInput ? path && pkgsInput ? stdenv then
      let
        evalConfig = import (pkgsInput.path + "/nixos/lib/eval-config.nix");
        instPkgsModule = { lib, ... }: {
          nixpkgs.hostPlatform = lib.mkOverride 1100 pkgsInput.stdenv.hostPlatform.system;
          nixpkgs.overlays = pkgsInput.overlays or [ ];
          nixpkgs.config =
            if builtins.isAttrs (pkgsInput.config or null) then
              pkgsInput.config
            else
              { };
        };
      in
      evalConfig {
        system = null;
        specialArgs = hostSpecialArgs;
        modules = [ instPkgsModule ] ++ hostModules;
      }
    else
      throw "pluto.lib.mkHive: nixpkgs for host '${name}' must be a nixpkgs flake input or an instantiated pkgs set";

  nodeNames =
    builtins.seq _validateTopLevel
      (builtins.filter (n: n != "meta" && n != "defaults") (builtins.attrNames rawHive));

  nixosConfigurations =
    if hasExistingConfigs then
      builtins.mapAttrs (name: cfg:
        let
          extraModules =
            (if cfg ? options && cfg.options ? deployment then [ ] else [ plutoModule ])
            ++ [
              atticAutoModule
              revisionAutoModule
              (makeHostDefaultModule name)
            ]
            ++ (if validatedHostFn != null then [ (makeMetaHostModule name) ] else [ ]);
        in
        if cfg ? extendModules then
          cfg.extendModules { modules = extraModules; }
        else
          throw "pluto.lib.mkHive: nixosConfigurations.${name} does not support extendModules (expected a NixOS system configuration)"
      ) spec.nixosConfigurations
    else
      builtins.listToAttrs (map (name:
        let
          pkgsInput = nodeNixpkgs.${name} or defaultNixpkgs;
          checkedPkgs =
            if pkgsInput != null then
              pkgsInput
            else
              throw "pluto.lib.mkHive: no nixpkgs input provided for host '${name}' (set meta.nixpkgs or nixpkgs)";
          nodeModule = rawHive.${name};
          hostSpecialArgs = baseSpecialArgs // (nodeSpecialArgs.${name} or { }) // {
            inherit name;
            nodes = nixosConfigurations;
          };
          hostModules =
            [
              plutoModule
              atticAutoModule
              revisionAutoModule
              defaultSystemModule
              (makeHostDefaultModule name)
            ]
            ++ (if validatedHostFn != null then [ (makeMetaHostModule name) ] else [ ])
            ++ (toList defaults)
            ++ (toList nodeModule);
        in
        {
          inherit name;
          value = evalWithPkgs name checkedPkgs hostSpecialArgs hostModules;
        }
      ) nodeNames);

  nodeMeta = builtins.mapAttrs (_name: cfg:
    cfg.config.deployment // {
      system = cfg.config.nixpkgs.hostPlatform.system;
      nixosRelease = cfg.config.system.nixos.release;
    }
  ) nixosConfigurations;

  jobs = builtins.mapAttrs (_name: cfg: cfg.config.system.build.toplevel) nixosConfigurations;
in
{
  meta = hiveMeta;
  inherit nodeMeta nixosConfigurations jobs;
}
