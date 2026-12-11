// Deterministic regression tests for the Fisher-KPP discretization itself
// (distinct from the arithmetic/certificate selftests in selftest.hpp).
// Run via `fkpp_solve selftest`. These guard the finite-difference stencil
// coefficients and CFL stability; they say nothing about certificate claims.
#pragma once

#include "fkpp_sim.hpp"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <string>

namespace fkpp {

inline int runSolverSelfTest() {
    int failures = 0;
    auto check = [&](bool cond, const std::string& name, const std::string& detail = "") {
        if (cond) { std::cout << "  ok   " << name << "\n"; }
        else { ++failures; std::cout << "  FAIL " << name << " " << detail << "\n"; }
    };

    std::cout << "[selftest] Fisher-KPP solver stencil / stability\n";

    // Regression for the -4-vs--2 directional coefficient bug: with the
    // correct 5-point split each directional second derivative has center
    // coefficient -2, so a spatially constant field is an exact stationary
    // solution of the diffusion operator (and with r=0 of the full update).
    {
        FkppParams p;
        p.nx = 48; p.ny = 48; p.hx = 1.0; p.hy = 1.0;
        p.D = 0.2; p.r = 0.0; p.cflSafety = 0.5; p.steps = 20;
        ThreadPool pool(2);
        FkppField<double> f(p);
        std::fill(f.u.begin(), f.u.end(), 0.5);
        f.unew.assign(f.u.size(), 0.0);
        f.run(2, pool, false);
        double maxDev = 0.0;
        for (double x : f.u) maxDev = std::max(maxDev, std::fabs(x - 0.5));
        check(maxDev < 1e-12,
              "constant field invariant under pure diffusion (directional center coeff -2)",
              "max deviation " + std::to_string(maxDev));
        bool finite = std::all_of(f.u.begin(), f.u.end(),
                                  [](double x) { return std::isfinite(x); });
        check(finite, "constant-field run stays finite");
    }

    // The configured dt must keep the highest discrete diffusion mode inside
    // the forward-Euler stability interval [-1, 1] (amplification factor).
    {
        FkppParams p; // flagship defaults: 1024^2, D=0.2, h=1, safety 0.5
        double dt = p.dt();
        double lambdaMax = 4.0 * p.D * (1.0 / (p.hx * p.hx) + 1.0 / (p.hy * p.hy));
        double nyq = 1.0 - dt * lambdaMax;
        check(dt <= p.stabilityDt() + 1e-15, "dt <= stability dt limit",
              "dt=" + std::to_string(dt) + " limit=" + std::to_string(p.stabilityDt()));
        check(nyq >= -1.0 - 1e-12 && nyq <= 1.0 + 1e-12,
              "Nyquist amplification factor within [-1,1]", "factor=" + std::to_string(nyq));
        check(std::fabs(nyq) < 1e-12, "default safety 0.5 damps the Nyquist mode to zero",
              "factor=" + std::to_string(nyq));
    }

    // A smooth radial pool must remain a healthy localized concentration
    // after a short integration (the old over-damped stencil collapsed the
    // whole grid to exactly zero within a few hundred steps).
    {
        FkppParams p;
        p.nx = 128; p.ny = 128; p.steps = 64;
        PoolInit init;
        init.cx = 64.0; init.cy = 64.0; init.radius = 24.0;
        init.width = 6.0; init.amplitude = 0.95;
        ThreadPool pool(2);
        FkppField<double> f(p);
        f.initializePool(init);
        f.run(2, pool, false);
        double center = f.u[f.idx(64, 64)];
        double mx = *std::max_element(f.u.begin(), f.u.end());
        bool finite = std::all_of(f.u.begin(), f.u.end(),
                                  [](double x) { return std::isfinite(x) && x >= -1e-12 && x <= 1.0 + 1e-9; });
        check(finite, "radial-pool run stays finite and within physical range");
        check(center > 0.5 && mx > 0.9,
              "radial pool retains high-concentration core after 64 steps",
              "center=" + std::to_string(center) + " max=" + std::to_string(mx));
        // The pool should still have a genuine 0.5 contour on the center row.
        int crossings = 0;
        for (int i = 0; i + 1 < p.nx; ++i) {
            double a = f.u[f.idx(i, 64)], b = f.u[f.idx(i + 1, 64)];
            if ((a - 0.5) * (b - 0.5) < 0.0) ++crossings;
        }
        check(crossings >= 2, "center row shows both sides of the pool",
              "strict sign changes=" + std::to_string(crossings));
    }

    std::cout << (failures == 0 ? "[solver-selftest] ALL TESTS PASSED\n"
                                : "[solver-selftest] " + std::to_string(failures) + " FAILURES\n");
    return failures == 0 ? 0 : 1;
}

} // namespace fkpp
