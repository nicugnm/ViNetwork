<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Kubernetes

One world as a single-replica StatefulSet: the supervisor and its sandboxed children in one pod (contracts §3.2,
cluster of one). Generic manifests only: no provider annotations, storage classes or load-balancer settings (D3).

| File | What |
|---|---|
| `statefulset.yaml` | the world pod: non-root (10001), read-only root, every capability dropped, `RuntimeDefault` seccomp, no service-account token, memory limit, a memory `emptyDir` at `/tmp`, a PVC at `/var/lib/vinetwork` |
| `service.yaml` | a headless Service (stable pod name) and a `LoadBalancer` Service for game UDP with `externalTrafficPolicy: Local` |
| `networkpolicy.yaml` | ingress: game UDP only; egress: DNS, and TCP 443 to the internet without private, link-local (cloud metadata) or loopback ranges |
| `selftest-job.yaml` | the proof: `vn-server self-test --json` with the same pod security settings |
| `kustomization.yaml` | the base (StatefulSet, Services, NetworkPolicy); the self-test Job is applied on its own |

## Proving the runtime

Run this first, on every node pool the world may run on. The Job must complete and print `"public_refused": null`.
Anything else names the missing barrier (`../container/README.md`, "What the runtime must allow"):

```sh
kubectl apply -f selftest-job.yaml
kubectl wait --for=condition=complete --timeout=180s job/vn-selftest
kubectl logs job/vn-selftest
```

## Rendering the world's overlay

`vn deploy render k8s` reads the world's `world.toml` and writes:
- `base/`: these files, byte for byte;
- `kustomization.yaml`: the name prefix `<world>-`, the label `app.kubernetes.io/instance: <world>`, the image, and
  patches for the edge port, the memory limit, the uid and the front port;
- `front-service.yaml`: only when the world has a `[front]` (TCP 443 outside, never port 80).

```sh
vn --data-dir <world dir> deploy render k8s --out overlay --image <registry>/vn-server@sha256:<digest>
vn deploy lint overlay/
```

`--uid` other than 10001 needs an image built with `--build-arg VN_UID=<uid>`. Without it, the image's
`/etc/group` does not name the pod's group, and `hosting.fs` cannot tell that the group-writable volume root belongs
to the world alone. The render prints a warning.

## Creating the world

Create the world once, inside the claim, before the first start. The StatefulSet mounts the volume at
`/var/lib/vinetwork` and runs the world in its `world/` subdirectory. With the prefix above, the claim is
`data-<world>-vn-world-0`.

The offline root CA key must not stay in the cluster (T4secu-13). Either print it once to the terminal
(`--root-key-out -`) and move it to offline media, or write it to a volume that is detached afterwards. One way is a
one-off pod with the same security context and the same claim, running:

```sh
vn world init <world> --dir /var/lib/vinetwork/world --profile production --root-key-out -
```

Then edit `world/world.toml` in the volume. For players outside the pod, set `[edge] bind = "0.0.0.0:47000"` and
`public = true`. That makes the world public under TD4, which is exactly when the self-test gate applies.

## Starting and checking

```sh
kubectl apply -k overlay
kubectl exec <world>-vn-world-0 -- /usr/local/bin/vn doctor --hosting --exposure
```

## Notes

- **Never scale above one replica.** Two pods on one world directory would be two worlds with the same keys. A
  StatefulSet rolling update stops the old pod before starting the new one, so every player is disconnected during
  an upgrade (`../../docs/runbooks/rolling-upgrade.md`).
- **Volume permissions.** `fsGroup: 10001` with `fsGroupChangePolicy: OnRootMismatch` sets the group of the volume
  root once. Without `OnRootMismatch`, the kubelet would re-add group bits to `secrets/` on every mount, and
  `vn doctor` (`perm.secrets`, `hosting.secrets`) would fail. The world lives in `world/` (0700), not in the volume
  root. `hosting.fs` accepts the group-writable volume root only when group 10001 belongs to the world user alone.
- **pids limit.** Kubernetes has no per-container pids field. The kubelet's `podPidsLimit` on the node bounds the pod
  (contracts B10). That limit sits on the pod's cgroup, the parent of the container's, which a container in its own
  cgroup namespace cannot see. So `vn doctor --hosting` (`hosting.cgroup`) inside the pod reports the memory limit
  and `pids.max max` even when the node sets `podPidsLimit`. Check that setting on the node.
- **Yama and Landlock** are node settings (`kernel.yama.ptrace_scope ≥ 1`, Landlock ABI ≥ 3). The self-test Job
  reports Landlock; `vn doctor --hosting` reports Yama.
- **NetworkPolicy** is enforced only when the cluster's network plugin implements it. Drop its second egress rule if
  no resource holds the `http` capability and nothing in the pod fetches over HTTPS.
- **Source addresses.** `externalTrafficPolicy: Local` keeps the client's address, which the edge needs for per-IP
  limits and path validation (contracts T8-T10). Off-site relays (M3) will sit in front of this Service.

## Verification status (2026-12-01)

- `kustomize build deploy/k8s` (kustomize v5.8.3) builds the base. `kubeconform -strict` (v0.8.0, default schemas)
  accepts its 4 resources and `selftest-job.yaml`.
- The overlay that `vn deploy render k8s` writes was built with kustomize and accepted by `kubeconform -strict`
  (5 resources). The rendered world used edge port 47123, a front on 47443, `--uid 20001`, `--memory 2G` and an image
  digest. The output has every name prefixed (`<world>-vn-world`, `-game`, `-front`), `serviceName` following the
  prefix, the ports, uid, fsGroup, memory request and limit, and the digest patched in.
- Nothing has been applied to a cluster: the Job, the StatefulSet and the world-creation pod have **not been run**.
  Whether `RuntimeDefault` on containerd or CRI-O lets the children sandbox themselves is therefore [ASSUMED] until
  the self-test Job passes on a real node.
- `vn deploy lint` and `../check.sh` check these files (vn-cli test `the_repository_deploy_tree_lints_clean`).
