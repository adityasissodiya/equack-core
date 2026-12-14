# DATA-only replay before and after the bounded ancestor check

before: commit 621f1b812a4bb3affd9b43453ee83c75dffbde10 source_id v3 27d886aa89439649db2f83cec181adb95b1fd51e2400ca84fe34356245434850
after: working tree (HEAD 621f1b812a4bb3affd9b43453ee83c75dffbde10) source_id v3 decd1ebcaea246f022dea6ff12cdb4441987d708d446c261d82823d0c3daf55c (frozen: /media/aditya/File System 21/equack-core/revision_jisa/evidence/jisa-round3-1/FROZEN_SOURCE_ID)

Each cell: median of the timed trials, with the minimum and maximum, in ms. Growth: median divided by the median at the smallest size of the same shape and side.

| shape | DATA | before ms (min-max) | after ms (min-max) | before/after | before growth | after growth | digests equal |
|---|---:|---:|---:|---:|---:|---:|---|
| chain | 10000 | 372.6 (371.4-373.0) | 353.2 (352.4-355.1) | 1.05 | 1.00 | 1.00 | True |
| chain | 20000 | 744.7 (744.2-745.5) | 710.9 (709.8-713.9) | 1.05 | 2.00 | 2.01 | True |
| chain | 50000 | 1873.0 (1856.1-1876.2) | 1965.7 (1963.5-1969.1) | 0.95 | 5.03 | 5.57 | True |
| chain | 100000 | 4283.4 (4128.4-4420.4) | 4456.3 (4395.4-4580.5) | 0.96 | 11.50 | 12.62 | True |
| dag8 | 10000 | 708.5 (708.0-715.2) | 352.6 (351.8-354.4) | 2.01 | 1.00 | 1.00 | True |
| dag8 | 20000 | 2248.9 (2232.7-2259.9) | 744.1 (743.2-744.2) | 3.02 | 3.17 | 2.11 | True |
| dag8 | 50000 | 14284.5 (14281.3-15089.6) | 1989.1 (1849.5-2059.1) | 7.18 | 20.16 | 5.64 | True |
| dag8 | 100000 | 63694.0 (62863.6-66194.4) | 3647.6 (3633.3-3685.7) | 17.46 | 89.90 | 10.35 | True |
