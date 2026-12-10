# Gmail and Drive for OpenClaw's agents through a narrow gateway. It holds the
# Google tokens under its own user; agents reach it only over a unix socket
# with an allowlisted API. Sending and new Gmail filters wait for a one-time
# code the person gets in their chat with the agent, and raw mail goes only to
# the tool-less reader agent. See README.md.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.google-gateway;
  state = "/var/lib/google-gateway";
  # Saved attachments: owned by the gateway, group-readable by the agents.
  attachments = "/var/lib/google-gateway-attachments";
  configFile = pkgs.writeText "google-gateway.json" (builtins.toJSON ({
    socket = "/run/google-gateway/api.sock";
    state_dir = state;
    openclaw_url = cfg.openclawUrl;
    reader_agent = cfg.readerAgent;
    poll_minutes = cfg.pollMinutes;
    digest_hour = cfg.digestHour;
    attachments_dir = attachments;
    attachment_max_mb = cfg.attachmentMaxMB;
    inherit (cfg) timezone profiles;
  } // lib.optionalAttrs (cfg.taxonomyFile != null) { taxonomy_file = "${cfg.taxonomyFile}"; }));
  env = {
    PYTHONDONTWRITEBYTECODE = "1";
    PYTHONUNBUFFERED = "1";
    GOOGLE_GATEWAY_CONFIG = "${configFile}";
  };
  run = lib.getExe cfg.package;
  # For the operator: `google-gateway auth <profile> /var/lib/google-gateway/client.json`.
  cli = pkgs.writeShellScriptBin "google-gateway" ''
    exec ${pkgs.util-linux}/bin/runuser -u google-gw -- ${pkgs.coreutils}/bin/env \
      ${lib.concatStringsSep " " (lib.mapAttrsToList (k: v: "${k}=${v}") env)} ${run} "$@"
  '';
in
{
  options.services.google-gateway = {
    enable = lib.mkEnableOption "the Google gateway for OpenClaw agents";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "google-gateway.packages.\${system}.default";
    };
    socketGroup = lib.mkOption {
      type = lib.types.str;
      default = "openclaw";
      description = "Group whose members (the OpenClaw agents) may use the socket.";
    };
    openclawUrl = lib.mkOption {
      type = lib.types.str;
      default = "http://127.0.0.1:18789";
    };
    readerAgent = lib.mkOption {
      type = lib.types.str;
      default = "mail-reader";
      description = "OpenClaw agent with every tool denied that reads mail and files.";
    };
    pollMinutes = lib.mkOption { type = lib.types.ints.positive; default = 10; };
    digestHour = lib.mkOption { type = lib.types.ints.between 0 23; default = 9; };
    timezone = lib.mkOption { type = lib.types.str; default = if config.time.timeZone != null then config.time.timeZone else "UTC";
      defaultText = "time.timeZone, or UTC when unset"; };
    taxonomyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Labels the gateway may set; null uses the package's taxonomy.json.";
    };
    attachmentMaxMB = lib.mkOption {
      type = lib.types.ints.positive;
      default = 25;
      description = "Largest attachment the gateway saves for the agents, and the most files one draft may carry, in MiB.";
    };
    attachmentsMaxAge = lib.mkOption {
      type = lib.types.str;
      default = "7d";
      description = "systemd-tmpfiles age after which saved attachments are deleted.";
    };
    environmentFile = lib.mkOption {
      type = lib.types.str;
      default = "${state}/secrets.env";
      description = ''
        OPENCLAW_GATEWAY_PASSWORD, OPENCLAW_HOOKS_TOKEN and TELEGRAM_BOT_TOKEN.
        The service does not start until it exists, so a first deploy succeeds.
      '';
    };
    profiles = lib.mkOption {
      description = "One per person: their Google account, main agent and Telegram user.";
      type = lib.types.attrsOf (lib.types.submodule {
        options = {
          account = lib.mkOption { type = lib.types.str; };
          main_agent = lib.mkOption { type = lib.types.str; };
          telegram_user_id = lib.mkOption { type = lib.types.int; };
        };
      });
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.google-gw = { };
    users.users.google-gw = {
      isSystemUser = true;
      group = "google-gw";
      home = state;
    };
    environment.systemPackages = [ cli ];
    # setgid: files under it keep the socket group, so the agents can read them.
    systemd.tmpfiles.rules = [ "d ${attachments} 2750 google-gw ${cfg.socketGroup} ${cfg.attachmentsMaxAge}" ];

    systemd.services.google-gateway = {
      description = "Google gateway for OpenClaw agents";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" "openclaw.service" ];
      unitConfig.ConditionPathExists = cfg.environmentFile;
      environment = env;
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        User = "google-gw";
        Group = "google-gw";
        ExecStart = "${run} serve";
        ExecStartPost = "+${pkgs.coreutils}/bin/chgrp ${cfg.socketGroup} /run/google-gateway /run/google-gateway/api.sock";
        EnvironmentFile = cfg.environmentFile;
        StateDirectory = "google-gateway";
        StateDirectoryMode = "0700";
        ReadWritePaths = [ attachments ];
        RuntimeDirectory = "google-gateway";
        RuntimeDirectoryMode = "0750";
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 30;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        MemoryMax = "512M";
      };
    };
  };
}
