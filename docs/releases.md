# Rahasya releases

The [release workflow](../.github/workflows/dockerpublish.yml) builds and tests Linux amd64 and ARM64. Merges to `main` and pushes to `dev` produce CI artifacts. Production publishing has a separate reviewer approval.

## Dev previews

Create a GitHub prerelease from the exact tested `dev` commit with a unique tag such as `v2.0.0-dev.1`. Keep the prerelease off the stable Latest channel. The workflow attaches the JARs and libraries and publishes the Java and Rust images with the prerelease suffix. The Docker job uses repository secrets `actor_docker_hub` and `release_docker_hub`. If GitHub immutable releases are enabled, attach preview downloads to the draft before publishing.

## Production setup

In the repository that owns the stable releases, create a GitHub Actions environment named `production`. Restrict deployments to the `main` branch, add required reviewers, and enable **Prevent self-review**. Disable administrator bypass so every production run requires review. Add `PRODUCTION_DOCKERHUB_USERNAME` and `PRODUCTION_DOCKERHUB_TOKEN` as environment secrets. The credential needs permission to push to `gsasikumar/forwardsecrecy`. The publisher checks that the environment has required reviewers and that its credentials are available before creating a release. [GitHub environment settings](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

## Production release

1. Confirm that CI passed for the `main` commit you intend to ship. In GitHub Actions, run **Cross-platform build and Docker release** from `main` with an unused stable version such as `v2.0.0`.
2. The release run captures the `main` commit at dispatch, builds and tests it on both architectures, and saves the tested container images and downloads. Review the commit SHA, test results, and requested version before approving the `production` job.
3. After approval, the job prepares a draft release, attaches the downloads, pushes both multi-architecture Docker tags, and publishes the GitHub release. Existing Docker tags are reused only when they point to the same image manifests. The GitHub release tag is created for the tested commit. A failed publication can leave a draft or a Docker image available, so rerun the failed job to complete the approved release.

The publisher stages architecture-specific images in Docker Hub under `build-<run-id>-<run-attempt>-<service>-<architecture>` tags. Use the versioned multi-architecture tags listed in the [main README](../README.md#services) to deploy.

[GitHub release approvals](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments)
