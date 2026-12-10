# Fetches a pinned file from snapshot.ubuntu.com, which can answer 5xx for
# longer than fetchurl's default retries last, and for some files for minutes,
# or serve a file at a few tens of kilobytes per second.
{ pkgs }:

let
  inherit (pkgs) lib;

  retries = 8;
  retryDelaySeconds = 8;

  # A transfer that stays below this rate for this long counts as failed, so
  # that the retries and then the next URL take over. A file with no second
  # URL keeps waiting instead.
  minBytesPerSecond = 262144;
  slowSeconds = 30;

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
let
  fallbackUrls = archiveUrls args.url;
in
pkgs.fetchurl (
  removeAttrs args [ "url" ]
  // {
    urls = [ args.url ] ++ fallbackUrls;
    curlOptsList = [
      "--retry"
      (toString retries)
      "--retry-delay"
      (toString retryDelaySeconds)
    ]
    ++ lib.optionals (fallbackUrls != [ ]) [
      "--speed-limit"
      (toString minBytesPerSecond)
      "--speed-time"
      (toString slowSeconds)
    ];
  }
)
