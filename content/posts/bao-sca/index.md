+++
title = "Leakage Detection in the Age of Open Silicon"
draft = true
date = 2026-12-14T19:40:38+02:00
taxonomies.tags = ["SCA"]
+++

The [baochip](https://baochip.com/) is a cool new microcontroller that has a lot of peripherals and hardware crypto modules, one thing in particular which caught my attention was the [vex-sim](https://github.com/baochip/vex-sim), the RTL simulator of the core, which also includes the gate-level netlist, all packaged nicely in a [verilator](https://github.com/verilator/verilator) simulation, this is something we never had before, mostly due to companies who don't care enough to do so (with the exception of [exceptional people](https://mith.ro/) who sometimes make it happen), and in the rare cases when [companies release RTL](https://www.arm.com/resources/research/enablement/academic-access), we don't really know how faithful it is, let alone the microarchitectural variations across different vendors.

Power consumption of a chip depends on a lot of factors, but most notably the _switching activity_ of cells, counting the toggles at each clock cycle (or the hamming distance between two consecutive clock cycles) is an estimate for the power consumption of a core.
