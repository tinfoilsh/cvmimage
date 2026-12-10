# Fetches a pinned file from snapshot.ubuntu.com, which can answer 5xx for
# longer than fetchurl's default retries last, and for some files for minutes.
{ pkgs }:

let
  inherit (pkgs) lib;

  retries = 8;
  retryDelaySeconds = 8;

  poolMarker = "/pool/";
  archivePool = "https://archive.ubuntu.com/ubuntu/pool/";

  # A package keeps its pool path and its bytes in the archive for as long as
  # its version is current there. The hash is checked whichever URL answers.
  archiveUrls =
    url:
    lib.optional (lib.hasInfix poolMarker url) (
      archivePool + lib.last (lib.splitString poolMarker url)
    );
in
args:
pkgs.fetchurl (
  removeAttrs args [ "url" ]
  // {
    urls = [ args.url ] ++ archiveUrls args.url;
    curlOptsList = [
      "--retry"
      (toString retries)
      "--retry-delay"
      (toString retryDelaySeconds)
    ];
  }
)
