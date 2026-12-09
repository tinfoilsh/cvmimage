# Fetches a pinned file from snapshot.ubuntu.com, which can answer 5xx for
# longer than fetchurl's default retries last before it serves an object.
{ pkgs }:

let
  retries = 8;
  retryDelaySeconds = 8;
in
args:
pkgs.fetchurl (
  args
  // {
    curlOptsList = [
      "--retry"
      (toString retries)
      "--retry-delay"
      (toString retryDelaySeconds)
    ];
  }
)
