"""Robot mobility models (2-D positions in metres, updated every DT seconds)."""
import numpy as np

DT = 0.5


class RandomWaypoint:
    def __init__(self, n, side, speed, rng):
        self.side, self.speed, self.rng = side, speed, rng
        self.pos = rng.random((n, 2)) * side
        self.target = rng.random((n, 2)) * side
        self.v = rng.uniform(*speed, n)

    def step(self, dt=DT):
        d = self.target - self.pos
        dist = np.linalg.norm(d, axis=1)
        arrive = dist <= self.v * dt
        move = np.where(arrive[:, None], d, d / np.maximum(dist, 1e-9)[:, None] * (self.v * dt)[:, None])
        self.pos += move
        k = int(arrive.sum())
        if k:
            self.target[arrive] = self.rng.random((k, 2)) * self.side
            self.v[arrive] = self.rng.uniform(*self.speed, k)


class Flock:
    """Boids (separation, alignment, cohesion) following a random-waypoint leader point."""

    def __init__(self, n, side, speed, rng, sep=60.0, view=250.0):
        self.side, self.speed, self.rng = side, speed, rng
        self.pos = side / 2 + rng.normal(0, side / 6, (n, 2))
        ang = rng.uniform(0, 2 * np.pi, n)
        self.vel = np.c_[np.cos(ang), np.sin(ang)] * speed[0]
        self.goal = RandomWaypoint(1, side, speed, rng)
        self.sep, self.view = sep, view

    def step(self, dt=DT):
        self.goal.step(dt)
        diff = self.pos[None, :, :] - self.pos[:, None, :]
        dist = np.linalg.norm(diff, axis=2) + np.eye(len(self.pos)) * 1e9
        near = dist < self.view
        cnt = np.maximum(near.sum(1), 1)[:, None]
        cohesion = (near[:, :, None] * self.pos[None]).sum(1) / cnt - self.pos
        align = (near[:, :, None] * self.vel[None]).sum(1) / cnt - self.vel
        close = dist < self.sep
        separation = -(close[:, :, None] * diff / dist[:, :, None] ** 2 * self.sep).sum(1)
        to_goal = self.goal.pos - self.pos
        acc = 0.02 * cohesion + 0.1 * align + 2.0 * separation + 0.02 * to_goal
        self.vel += acc * dt
        sp = np.linalg.norm(self.vel, axis=1, keepdims=True)
        self.vel *= np.clip(sp, self.speed[0], self.speed[1]) / np.maximum(sp, 1e-9)
        self.pos += self.vel * dt


class Static:
    def __init__(self, n, side, speed, rng):
        self.pos = rng.random((n, 2)) * side

    def step(self, dt=DT):
        pass


MODELS = {"rwp": RandomWaypoint, "flock": Flock, "static": Static}


def arena_side(n: int, comm_range: float, mean_neighbours: float) -> float:
    """Square side giving the requested mean neighbour count for uniform placement."""
    density = (mean_neighbours + 1) / (np.pi * comm_range ** 2)
    return float(np.sqrt(n / density))
