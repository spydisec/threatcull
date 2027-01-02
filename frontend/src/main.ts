// SPDX-License-Identifier: AGPL-3.0-only
// Entry point of the islands bundle (loaded with defer on logged-in pages).
import { initCharts } from "./charts";
import { initCopy } from "./copy";
import { initCsrf } from "./csrf";
import { initElapsed } from "./elapsed";
import { initFileSize } from "./filesize";
import { initFilters } from "./filter";
import { initFolds } from "./folds";
import { initRefresh } from "./refresh";
import { initReveal } from "./reveal";

initCsrf();
initCopy();
initFilters();
initFolds();
initCharts();
initElapsed();
initRefresh();
initReveal();
initFileSize();
