{
  description = "NixOS fleet deployment tool for multi-repo hives";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      plutoModule = import ./nix/module.nix;
      mkHive = import ./nix/mkHive.nix { inherit plutoModule; };
    in
    {
      nixosModules = {
        default = plutoModule;
        pluto = plutoModule;
      };

      lib = {
        inherit mkHive;
      };

      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          plutoPkg = pkgs.rustPlatform.buildRustPackage {
            pname = "pluto";
            version = "0.1.0";
            src = self;
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            nativeCheckInputs = [ pkgs.git pkgs.flock ];
            postInstall = ''
              wrapProgram $out/bin/pluto \
                --suffix PATH : ${pkgs.lib.makeBinPath [ pkgs.nix-eval-jobs ]}
            '';
            meta = {
              description = "NixOS fleet deployment tool for multi-repo hives";
              mainProgram = "pluto";
            };
          };
        in
        {
          default = plutoPkg;
          pluto = plutoPkg;
        }
      );

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.rustc
              pkgs.cargo
              pkgs.clippy
              pkgs.rustfmt
              pkgs.pkg-config
              pkgs.nix-eval-jobs
              pkgs.grype
              pkgs.flock
            ];
          };
        }
      );

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = nixpkgs.lib;

          multiHive = mkHive {
            inherit nixpkgs;
            specialArgs = { inputs = { inherit self nixpkgs; }; };
            file = ./tests/fixtures/hive/hive.nix;
          };

          singleHive = mkHive {
            inherit nixpkgs;
            file = ./tests/fixtures/single-builder.nix;
          };

          instPkgs = import nixpkgs {
            system = "x86_64-linux";
            config.allowUnfree = true;
          };

          directHive = mkHive {
            meta = {
              name = "direct-inst-pkgs";
              nixpkgs = instPkgs;
              builder = "my-builder";
              buildLocal = true;
              audit = {
                maxLockAgeDays = 14;
                ignore = [ "firewall-disabled" ];
                ignoreCves."CVE-2024-0001" = {
                  reason = "not reachable";
                  expires = "2027-01-01";
                };
              };
              attic = {
                endpoint = "https://attic.vpn.internal/";
                cache = "fleet";
              };
              host = name: "${name}.tail.internal";
              nodeSpecialArgs.app-01 = { customRole = "api"; };
            };
            defaults = [
              ({ ... }: {
                system.stateVersion = "25.05";
                fileSystems."/" = {
                  device = "/dev/null";
                  fsType = "ext4";
                };
                boot.loader.grub.enable = false;
              })
              ({ ... }: {
                deployment.tags = [ "base" ];
              })
            ];
            app-01 = [
              ({ customRole, ... }: {
                networking.hostName = "app-01";
                environment.etc."role".text = customRole;
              })
              ({ ... }: {
                deployment.tags = [ "app" ];
              })
            ];
            custom-01 = { ... }: {
              networking.hostName = "custom-01";
              deployment.host = "10.99.0.1";
              deployment.port = 2222;
              deployment.buildLocal = false;
              deployment.audit.ignore = [ "ssh-password-auth" ];
            };
            broken-01 = { ... }: {
              deployment.host = throw "broken-host-should-not-be-forced";
            };
          };

          configHostHive = mkHive {
            meta = {
              nixpkgs = nixpkgs;
              system = "x86_64-linux";
              host = { name, config, ... }: "${config.networking.hostName}.net.internal";
            };
            defaults = { ... }: {
              system.stateVersion = "25.05";
              fileSystems."/" = {
                device = "/dev/null";
                fsType = "ext4";
              };
              boot.loader.grub.enable = false;
            };
            db-01 = { ... }: {
              networking.hostName = "primary-db";
            };
          };

          existingConfigs = {
            plain-host = nixpkgs.lib.nixosSystem {
              system = "x86_64-linux";
              modules = [
                ({ ... }: {
                  system.stateVersion = "25.05";
                  fileSystems."/" = {
                    device = "/dev/null";
                    fsType = "ext4";
                  };
                  boot.loader.grub.enable = false;
                  networking.hostName = "plain-host";
                })
              ];
            };
            tagged-host = nixpkgs.lib.nixosSystem {
              system = "x86_64-linux";
              modules = [
                plutoModule
                ({ ... }: {
                  system.stateVersion = "25.05";
                  fileSystems."/" = {
                    device = "/dev/null";
                    fsType = "ext4";
                  };
                  boot.loader.grub.enable = false;
                  networking.hostName = "tagged-host";
                  deployment = {
                    host = "tagged.custom.internal";
                    tags = [ "existing" ];
                  };
                })
              ];
            };
          };

          wrappedHive = mkHive {
            nixosConfigurations = existingConfigs;
            meta = {
              name = "wrapped";
              host = name: "${name}.corp.internal";
            };
          };

          typoCheck = builtins.tryEval (mkHive {
            meta.nixpkgs = nixpkgs;
            default = { ... }: { };
          }).meta;

          rolloutTypoCheck = builtins.tryEval (mkHive {
            meta = {
              nixpkgs = nixpkgs;
              rollout.waveMaxFailures = 1;
            };
          }).meta.rollout;

          rolloutNullHive = mkHive {
            meta = {
              nixpkgs = nixpkgs;
              rollout = {
                canary = 1;
                maxFailures = null;
              };
            };
          };

          rolloutInvalidChecks = map
            (rollout: builtins.tryEval (mkHive {
              meta = {
                nixpkgs = nixpkgs;
                inherit rollout;
              };
            }).meta.rollout)
            [
              1
              { concurrency = 0; }
              { canary = -1; }
              { maxFailures = -1; }
              { maxFailures = "bad"; }
            ];

          rollbackTestBase = { ... }: {
            nixpkgs.hostPlatform = "x86_64-linux";
            system.stateVersion = "25.05";
            fileSystems."/" = {
              device = "/dev/null";
              fsType = "ext4";
            };
            boot.loader.grub.enable = false;
          };

          newRollbackOptionCheck = builtins.tryEval (mkHive {
            meta.nixpkgs = nixpkgs;
            good-host = {
              imports = [ rollbackTestBase ];
              deployment.magicRollback.activateTimeoutSecs = 60;
            };
          }).nodeMeta.good-host.magicRollback;

          oldRollbackOptionCheck = builtins.tryEval (mkHive {
            meta.nixpkgs = nixpkgs;
            bad-host = {
              imports = [ rollbackTestBase ];
              deployment.magicRollback.confirmTimeoutSecs = 60;
            };
          }).nodeMeta.bad-host.magicRollback;

          expectedRev = self.rev or self.dirtyRev or "dirty";

          assertions = [
            (multiHive.meta.name == "office-edge")
            (multiHive.meta.builder.x86_64-linux == "ssh://builder-x86.vpn.internal")
            (multiHive.meta.builder.aarch64-linux == "ssh://builder-arm.vpn.internal")
            (multiHive.meta.attic.cache == "fleet")
            (multiHive.meta.buildLocal == null)
            (multiHive.meta.rollout.concurrency == 8)
            (multiHive.meta.rollout.canary == 1)
            (multiHive.meta.rollout.maxFailures == 1)

            (singleHive.meta.name == "single-builder")
            (singleHive.meta.builder == "ssh://builder.vpn.internal")
            (singleHive.meta.rollout.concurrency == 16)
            (singleHive.meta.rollout.canary == 1)
            (singleHive.meta.rollout.maxFailures == 0)
            (singleHive.nodeMeta.web-01.host == "web-01")
            (singleHive.nodeMeta.web-01.user == null)
            (singleHive.nodeMeta.web-01.port == null)
            (singleHive.nodeMeta.web-01.wave == 1)

            (multiHive.nodeMeta.raspi-01.system == "aarch64-linux")
            (multiHive.nodeMeta.raspi-01.buildOnTarget == true)
            (multiHive.nodeMeta.raspi-01.magicRollback.activateTimeoutSecs == 180)
            (multiHive.nodeMeta.nuc-01.magicRollback.activateTimeoutSecs == 120)
            (multiHive.nodeMeta.raspi-01.wave == 0)
            (multiHive.nodeMeta.raspi-01.user == null)
            (multiHive.nodeMeta.raspi-01.port == null)

            (multiHive.nodeMeta.nuc-01.system == "x86_64-linux")
            (multiHive.nodeMeta.nuc-01.nixosRelease == nixpkgs.lib.trivial.release)
            (multiHive.nodeMeta.nuc-01.proxyJump == null)
            (multiHive.nodeMeta.nuc-01.sshOpts == [ ])
            (multiHive.nodeMeta.nuc-01.checks.api-ready.type == "http")
            (multiHive.nodeMeta.nuc-01.checks.api-ready.origin == "remote")
            (multiHive.nodeMeta.nuc-01.watchUnits == [ "my-api.service" ])

            (multiHive.nixosConfigurations.nuc-01.config.environment.etc."pluto-peer".text == "vm-01.vpn.internal")
            (multiHive.nixosConfigurations.nuc-01.config.nix.settings.extra-substituters == [ "https://attic.vpn.internal/fleet" ])
            (multiHive.nixosConfigurations.nuc-01.config.nix.settings.extra-trusted-public-keys == [ "fleet:ABC123DEF456=" ])
            (multiHive.nixosConfigurations.nuc-01.config.system.configurationRevision == expectedRev)

            (multiHive.jobs.vm-01.drvPath == multiHive.nixosConfigurations.vm-01.config.system.build.toplevel.drvPath)
            (multiHive.jobs.vm-01.outPath == multiHive.nixosConfigurations.vm-01.config.system.build.toplevel.outPath)
            (multiHive.jobs.raspi-01.system == "aarch64-linux")

            (directHive.meta.name == "direct-inst-pkgs")
            (directHive.meta.builder == "my-builder")
            (directHive.meta.buildLocal == true)
            (directHive.meta.audit.maxLockAgeDays == 14)
            (directHive.meta.audit.ignore.firewall-disabled.reason == null)
            (directHive.meta.audit.ignoreCves."CVE-2024-0001".expires == "2027-01-01")
            (directHive.meta.attic.endpoint == "https://attic.vpn.internal")
            (directHive.meta.attic.publicKey == null)
            (directHive.nodeMeta.app-01.host == "app-01.tail.internal")
            (directHive.nodeMeta.app-01.system == "x86_64-linux")
            (directHive.nodeMeta.app-01.port == null)
            (directHive.nodeMeta.app-01.buildLocal == null)
            (lib.sort builtins.lessThan directHive.nodeMeta.app-01.tags == [ "app" "base" ])
            (directHive.nixosConfigurations.app-01.config.environment.etc."role".text == "api")
            (directHive.nixosConfigurations.app-01.config.nixpkgs.config.allowUnfree == true)
            (directHive.nixosConfigurations.app-01.config.nix.settings.extra-substituters == [ "https://attic.vpn.internal/fleet" ])
            (directHive.nodeMeta.custom-01.host == "10.99.0.1")
            (directHive.nodeMeta.custom-01.port == 2222)
            (directHive.nodeMeta.custom-01.buildLocal == false)
            (directHive.nodeMeta.custom-01.audit.ignore == [ "ssh-password-auth" ])
            (builtins.elem "broken-01" (builtins.attrNames directHive.nodeMeta))

            (configHostHive.nodeMeta.db-01.host == "primary-db.net.internal")
            (configHostHive.nodeMeta.db-01.system == "x86_64-linux")

            (wrappedHive.meta.name == "wrapped")
            (wrappedHive.nodeMeta.plain-host.host == "plain-host.corp.internal")
            (wrappedHive.nodeMeta.plain-host.nixosRelease == nixpkgs.lib.trivial.release)
            (wrappedHive.nodeMeta.plain-host.port == null)
            (wrappedHive.nodeMeta.tagged-host.host == "tagged.custom.internal")
            (wrappedHive.nodeMeta.tagged-host.tags == [ "existing" ])

            (builtins.isString multiHive.nodeMeta.raspi-01.nixosRelease)
            (multiHive.nodeMeta.raspi-01.nixosRelease == nixpkgs.lib.trivial.release)

            (rolloutNullHive.meta.rollout.concurrency == 16)
            (rolloutNullHive.meta.rollout.canary == 1)
            (rolloutNullHive.meta.rollout.maxFailures == null)

            (!typoCheck.success)
            (!rolloutTypoCheck.success)
            (newRollbackOptionCheck.success && newRollbackOptionCheck.value.activateTimeoutSecs == 60)
            (!oldRollbackOptionCheck.success)
            (lib.all (c: !c.success) rolloutInvalidChecks)
          ];

          allOk = lib.all (x: x) assertions;
        in
        {
          hive-eval =
            if !allOk then
              throw "pluto hive-eval check failed"
            else
              pkgs.runCommand "pluto-hive-eval-check" { } ''
                echo "hive-eval ok (${toString (builtins.length assertions)} assertions)" > $out
              '';
        }
      );
    };
}
