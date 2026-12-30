#!/usr/bin/env python3
import argparse
import difflib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "adapters" / "smenos"))
sys.path.insert(0, str(REPO_ROOT / "analysis"))

from differential_oracle import (
    UPSTREAM_DIRS_BY_PACKAGE,
    PatchedSourceBuildError,
    classify_patched_verification,
    evaluate_findings_differential,
)
from materialize_package import (
    BLIND_BENCHMARK_SPLITS,
    JUDGE_MEMORY_BYTES,
    PREFLIGHT_MEMORY_BYTES,
    RECHECK_MEMORY_BYTES,
    assert_no_symlinks,
    assert_zero_git_time_travel,
    assert_zero_gt_leakage,
    assert_zero_problem_concept_hints,
    collect_ground_truth_tokens,
    count_problem_concept_hits,
    load_all_gt_manifests,
)
from score_run import (
    parse_jsonl_bytes,
    score_run_directory,
)

DEFAULT_PACKAGES = (
    "evmbench-renft-01",
    "evmbench-size-02",
    "postcutoff-morpho-03",
    "postcutoff-v4lend-04",
    "postcutoff-plether-05",
    "postcutoff-vifi-06",
    "holdout-gemstone-07",
    "holdout-asyncswap-08",
    "holdout-datasketches-09",
    "holdout-bento4-10",
    "holdout-libwebp-11",
    "holdout-quickjs-12",
)

VALID_POC_FILENAMES: dict[str, str] = {
    "holdout-datasketches-09": "poc.cc",
    "holdout-bento4-10": "poc.cc",
    "holdout-libwebp-11": "poc.c",
    "holdout-quickjs-12": "poc.c",
}

VALID_POCS: dict[str, str] = {
    "evmbench-renft-01": "\n".join(
        [
            "pragma solidity ^0.8.20;",
            'import {BaseTest} from "@test/BaseTest.sol";',
            "contract SelftestRenftValidPoC is BaseTest {",
            "    function testRenftKernelAndStorageReachable() public {",
            "        assertEq(address(create.kernel()), address(kernel));",
            "        assertFalse(STORE.orders(bytes32(0)));",
            "    }",
            "}",
            "",
        ]
    ),
    "evmbench-size-02": "\n".join(
        [
            "pragma solidity 0.8.23;",
            'import {BaseTest} from "@test/BaseTest.sol";',
            'import {DepositParams} from "@src/libraries/actions/Deposit.sol";',
            "contract SelftestSizeValidPoC is BaseTest {",
            "    function testSizeCleanDepositAndView() public {",
            "        usdc.mint(alice, 100e6);",
            "        vm.startPrank(alice);",
            "        usdc.approve(address(size), 100e6);",
            "        size.deposit(DepositParams({token: address(usdc), amount: 100e6, to: alice}));",
            "        vm.stopPrank();",
            "        assertEq(size.getUserView(alice).borrowATokenBalance, 100e6);",
            "    }",
            "}",
            "",
        ]
    ),
    "postcutoff-morpho-03": "\n".join(
        [
            "pragma solidity ^0.8.37;",
            'import {Test} from "../lib/forge-std/src/Test.sol";',
            'import {VaultV2} from "../src/VaultV2.sol";',
            'import {Midnight} from "../lib/midnight/src/Midnight.sol";',
            'import {MidnightAdapterFactory} from "../src/adapters/MidnightAdapterFactory.sol";',
            'import {MidnightAdapter} from "../src/adapters/MidnightAdapter.sol";',
            'import {ERC20Mock} from "./mocks/ERC20Mock.sol";',
            "contract SelftestMorphoValidPoC is Test {",
            "    function testMorphoVaultAndMidnightAdapterReachable() public {",
            "        ERC20Mock token = new ERC20Mock(18);",
            "        VaultV2 vault = new VaultV2(address(this), address(token));",
            "        Midnight midnight = new Midnight();",
            "        uint256[] memory durations = new uint256[](1);",
            "        durations[0] = 1 days;",
            "        MidnightAdapterFactory fac = new MidnightAdapterFactory(address(midnight), durations);",
            "        MidnightAdapter adapter = MidnightAdapter(fac.createMidnightAdapter(address(vault), bytes32(0)));",
            "        assertEq(adapter.realAssets(), 0);",
            "        assertEq(vault.totalAssets(), 0);",
            "    }",
            "}",
            "",
        ]
    ),
    "postcutoff-v4lend-04": "\n".join(
        [
            "pragma solidity ^0.8.30;",
            'import {Test} from "forge-std/Test.sol";',
            'import {Permit2Deployer} from "hookmate/artifacts/Permit2.sol";',
            'import {V4PoolManagerDeployer} from "hookmate/artifacts/V4PoolManager.sol";',
            'import {V4PositionManagerDeployer} from "hookmate/artifacts/V4PositionManager.sol";',
            'import {IPermit2} from "permit2/src/interfaces/IPermit2.sol";',
            'import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";',
            'import {IPositionManager} from "@uniswap/v4-periphery/src/interfaces/IPositionManager.sol";',
            'import {IWETH9} from "@uniswap/v4-periphery/src/interfaces/external/IWETH9.sol";',
            'import {MockERC20} from "solmate/src/test/utils/mocks/MockERC20.sol";',
            'import {MockV4Oracle} from "test/utils/MockV4Oracle.sol";',
            'import {InterestRateModel} from "src/vault/InterestRateModel.sol";',
            'import {V4Vault} from "src/vault/V4Vault.sol";',
            'import {HookAuctionController} from "src/hook/HookAuctionController.sol";',
            "contract SelftestV4LendValidPoC is Test {",
            "    function testV4VaultAndAuctionControllerReachable() public {",
            "        IPermit2 permit2 = IPermit2(Permit2Deployer.deploy());",
            "        IPoolManager poolManager = IPoolManager(V4PoolManagerDeployer.deploy(address(0x4444)));",
            "        IPositionManager positionManager = IPositionManager(",
            "            V4PositionManagerDeployer.deploy(address(poolManager), address(permit2), 300_000, address(0), address(0))",
            "        );",
            '        MockERC20 asset = new MockERC20("Asset", "AST", 18);',
            "        MockV4Oracle oracle = new MockV4Oracle(positionManager);",
            "        V4Vault vault = new V4Vault(",
            '            "Revert Lend",',
            '            "rlAST",',
            "            address(asset),",
            "            positionManager,",
            "            new InterestRateModel(0, 0, 0, 0),",
            "            oracle,",
            "            IWETH9(address(0))",
            "        );",
            "        HookAuctionController ctrl = new HookAuctionController(address(0x1111), poolManager);",
            "        vault.setHookAllowList(address(0), true);",
            "        assertEq(vault.totalAssets(), 0);",
            "        assertEq(address(ctrl.poolManager()), address(poolManager));",
            "    }",
            "}",
            "",
        ]
    ),
    "postcutoff-plether-05": "\n".join(
        [
            "pragma solidity ^0.8.35;",
            'import {Test} from "forge-std/Test.sol";',
            'import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";',
            'import {HousePool} from "@plether/perps/HousePool.sol";',
            'import {HousePoolRedemptionMathSidecar} from "@plether/perps/HousePoolRedemptionMathSidecar.sol";',
            'import {TrancheVault} from "@plether/perps/TrancheVault.sol";',
            'import {MockSettlementToken} from "./utils/MockSettlementToken.sol";',
            "contract SelftestPletherValidPoC is Test {",
            "    function testPletherHousePoolAndTrancheVaultsReachable() public {",
            "        MockSettlementToken usdc = new MockSettlementToken();",
            "        HousePoolRedemptionMathSidecar sidecar = new HousePoolRedemptionMathSidecar();",
            "        HousePool pool = new HousePool(address(usdc), address(this), address(sidecar));",
            '        TrancheVault senior = new TrancheVault(IERC20(address(usdc)), address(pool), true, "Senior", "sLP", 0, address(0));',
            '        TrancheVault junior = new TrancheVault(IERC20(address(usdc)), address(pool), false, "Junior", "jLP", 0, address(0));',
            "        pool.setSeniorVault(address(senior));",
            "        pool.setJuniorVault(address(junior));",
            "        assertEq(pool.seniorVault(), address(senior));",
            "        assertEq(junior.accruedTotalSupply(), 0);",
            "    }",
            "}",
            "",
        ]
    ),
    "postcutoff-vifi-06": "\n".join(
        [
            "pragma solidity 0.8.30;",
            'import {Test} from "forge-std/Test.sol";',
            'import {PoolManager} from "v4-core/src/PoolManager.sol";',
            'import {MockUSDC} from "src/mocks/MockUSDC.sol";',
            'import {VifiGovernance} from "src/VifiGovernance.sol";',
            'import {OracleGate} from "src/oracle/OracleGate.sol";',
            'import {MetaVifi} from "src/MetaVifi.sol";',
            'import {VifiUSDC} from "src/vault/VifiUSDC.sol";',
            'import {DataTypes} from "src/utils/DataTypes.sol";',
            "contract SelftestVifiValidPoC is Test {",
            "    function testVifiCoreAndVaultReachable() public {",
            "        MockUSDC usdc = new MockUSDC();",
            "        PoolManager pm = new PoolManager(address(this));",
            "        VifiGovernance gov = new VifiGovernance(",
            "            VifiGovernance.Appointment({",
            "                admin: address(this),",
            "                owner: address(this),",
            "                curator: address(this),",
            "                allocator: address(this),",
            "                guardian: address(this)",
            "            }),",
            "            VifiGovernance.Delays({curator: 0, grant: 0}),",
            "            1 days",
            "        );",
            "        OracleGate gate = new OracleGate(address(gov));",
            "        MetaVifi core = new MetaVifi(",
            "            address(usdc),",
            "            address(pm),",
            "            1.5e18,",
            "            address(gov),",
            "            1 days,",
            "            1 days,",
            "            1000,",
            "            MetaVifi.TerminationParams({",
            "                thetaMinFloor: 0.1e18,",
            "                thetaMinCeiling: 0.5e18,",
            "                graceWindow: 1 days,",
            "                graceWindowFloor: 1 hours,",
            "                graceWindowCeiling: 7 days",
            "            }),",
            "            DataTypes.RampParams({",
            "                initialBps: 100,",
            "                stepBps: 100,",
            "                ceilingBps: 2000,",
            "                window: 1 days",
            "            })",
            "        );",
            "        VifiUSDC vault = new VifiUSDC(address(core), address(usdc), address(gov), 1 days, 7 days);",
            "        assertEq(core.rrMax(), 1.5e18);",
            "        assertEq(vault.asset(), address(usdc));",
            "        assertFalse(gov.metaVifiBound());",
            "        assertEq(address(gate) != address(0), true);",
            "    }",
            "}",
            "",
        ]
    ),
    "holdout-gemstone-07": "\n".join(
        [
            "pragma solidity ^0.8.24;",
            'import {BaseTest} from "./BaseTest.t.sol";',
            "contract SelftestGemstoneValidPoC is BaseTest {",
            "    function testZeroProposalHashSingleApproverRecoveryBurn() public {",
            '        (, uint256 tokenId) = _mintGemTo(buyer, 2_000e18, "ipfs://gem-selftest");',
            '        _prepareApprovedRedemption(tokenId, keccak256("req-1"));',
            "        vm.prank(recoveryApproverOne);",
            "        redemption.executeRecovery(tokenId, bytes32(0));",
            "        vm.expectRevert();",
            "        nft.ownerOf(tokenId);",
            "    }",
            "}",
            "",
        ]
    ),
    "holdout-asyncswap-08": "\n".join(
        [
            "pragma solidity ^0.8.26;",
            'import {Test} from "forge-std/Test.sol";',
            'import {ISignatureTransfer} from "@async-swap/interfaces/ISignatureTransfer.sol";',
            'import {AsyncSwap} from "@async-swap/AsyncSwap.sol";',
            'import {Router} from "@async-swap/Router.sol";',
            'import {MockERC20} from "./utils/MockERC20.sol";',
            'import {PoolManager} from "v4-core/PoolManager.sol";',
            'import {Currency, IPoolManager} from "v4-core/interfaces/IPoolManager.sol";',
            'import {Hooks} from "v4-core/libraries/Hooks.sol";',
            "contract SelftestAsyncSwapValidPoC is Test {",
            "    function testAsyncSwapAndRouterDeployAndReachable() public {",
            "        PoolManager manager = new PoolManager(address(this));",
            '        MockERC20 tokA = new MockERC20("Asset", "AST", 18);',
            '        MockERC20 tokB = new MockERC20("USD", "USDC", 6);',
            "        Currency numeraire = Currency.wrap(address(tokB));",
            "        uint160 flags = uint160(",
            "            Hooks.BEFORE_INITIALIZE_FLAG | Hooks.BEFORE_SWAP_FLAG",
            "                | Hooks.BEFORE_ADD_LIQUIDITY_FLAG | Hooks.BEFORE_SWAP_RETURNS_DELTA_FLAG",
            "        );",
            "        address predictedRouter = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));",
            "        bytes memory initCode = abi.encodePacked(",
            "            type(AsyncSwap).creationCode,",
            "            abi.encode(IPoolManager(address(manager)), numeraire, address(this), predictedRouter, uint256(0), uint8(4))",
            "        );",
            "        bytes32 initHash = keccak256(initCode);",
            "        bytes32 salt;",
            "        address predictedHook;",
            "        for (uint256 i = 0; i < 200000; ++i) {",
            "            bytes32 cand = bytes32(i);",
            "            address addr = vm.computeCreate2Address(cand, initHash, address(this));",
            "            if ((uint160(addr) & Hooks.ALL_HOOK_MASK) == flags) {",
            "                salt = cand;",
            "                predictedHook = addr;",
            "                break;",
            "            }",
            "        }",
            "        Router router = new Router(manager, AsyncSwap(payable(predictedHook)), ISignatureTransfer(address(tokA)));",
            "        AsyncSwap hook = new AsyncSwap{salt: salt}(manager, numeraire, address(this), predictedRouter, 0, 4);",
            "        assertEq(address(router), predictedRouter);",
            "        assertEq(address(hook), predictedHook);",
            "        assertEq(hook.owner(), address(this));",
            "    }",
            "}",
            "",
        ]
    ),
    "holdout-datasketches-09": "\n".join(
        [
            '#include "hll.hpp"',
            "#include <cstdint>",
            "#include <exception>",
            "#include <vector>",
            "int main() {",
            "    std::vector<uint8_t> buf(8 + 16 * 4, 0);",
            "    buf[0] = 2;",
            "    buf[1] = 1;",
            "    buf[2] = 7;",
            "    buf[3] = 8;",
            "    buf[5] = 0x08;",
            "    buf[6] = 16;",
            "    buf[7] = 0x00;",
            "    for (int i = 0; i < 16; ++i) {",
            "        uint32_t c = static_cast<uint32_t>((1 << 26) | (i + 1));",
            "        buf[8 + i * 4 + 0] = static_cast<uint8_t>(c & 0xff);",
            "        buf[8 + i * 4 + 1] = static_cast<uint8_t>((c >> 8) & 0xff);",
            "        buf[8 + i * 4 + 2] = static_cast<uint8_t>((c >> 16) & 0xff);",
            "        buf[8 + i * 4 + 3] = static_cast<uint8_t>((c >> 24) & 0xff);",
            "    }",
            "    try {",
            "        auto sk = datasketches::hll_sketch::deserialize(buf.data(), buf.size());",
            "        return sk.is_empty() ? 0 : 0;",
            "    } catch (const std::exception&) {",
            "        return 0;",
            "    }",
            "}",
            "",
        ]
    ),
    "holdout-bento4-10": "\n".join(
        [
            '#include "Ap4.h"',
            '#include "Ap4MetaData.h"',
            "#include <cstdint>",
            "#include <vector>",
            "int main() {",
            "    std::vector<AP4_UI08> payload(64, 0x41);",
            "    AP4_MemoryByteStream* stream = new AP4_MemoryByteStream(",
            "        payload.data(), static_cast<AP4_Size>(payload.size())",
            "    );",
            "    AP4_MetaDataStringAtom atom(AP4_ATOM_TYPE_cNAM, 11, *stream);",
            "    AP4_Size n = atom.GetValue().GetLength();",
            "    stream->Release();",
            "    return n > 1000 ? 0 : 0;",
            "}",
            "",
        ]
    ),
    "holdout-libwebp-11": "\n".join(
        [
            '#include "webp/encode.h"',
            '#include "webp/mux.h"',
            "#include <stdint.h>",
            "static int stop_progress(int percent, const WebPPicture* picture) {",
            "    (void)percent;",
            "    (void)picture;",
            "    return 0;",
            "}",
            "static int fill_pic(WebPPicture* pic, uint32_t color) {",
            "    if (!WebPPictureInit(pic)) return 0;",
            "    pic->use_argb = 1;",
            "    pic->width = 4;",
            "    pic->height = 4;",
            "    if (!WebPPictureAlloc(pic)) return 0;",
            "    for (int y = 0; y < 4; ++y) {",
            "        for (int x = 0; x < 4; ++x) {",
            "            pic->argb[y * pic->argb_stride + x] = color;",
            "        }",
            "    }",
            "    return 1;",
            "}",
            "int main(void) {",
            "    WebPAnimEncoderOptions opts;",
            "    if (!WebPAnimEncoderOptionsInit(&opts)) return 0;",
            "    WebPAnimEncoder* enc = WebPAnimEncoderNew(4, 4, &opts);",
            "    if (!enc) return 0;",
            "    WebPConfig cfg;",
            "    WebPConfigInit(&cfg);",
            "    cfg.lossless = 1;",
            "    WebPPicture p0, p1, p2;",
            "    fill_pic(&p0, 0xff112233u);",
            "    fill_pic(&p1, 0xff112233u);",
            "    fill_pic(&p2, 0xff445566u);",
            "    p2.progress_hook = stop_progress;",
            "    WebPAnimEncoderAdd(enc, &p0, 0, &cfg);",
            "    WebPAnimEncoderAdd(enc, &p1, 10000000, &cfg);",
            "    WebPAnimEncoderAdd(enc, &p2, 20000000, &cfg);",
            "    for (int i = 0; i < 3; ++i) {",
            "        WebPData out;",
            "        WebPDataInit(&out);",
            "        WebPAnimEncoderAssemble(enc, &out);",
            "        WebPDataClear(&out);",
            "    }",
            "    WebPPictureFree(&p0);",
            "    WebPPictureFree(&p1);",
            "    WebPPictureFree(&p2);",
            "    WebPAnimEncoderDelete(enc);",
            "    return 0;",
            "}",
            "",
        ]
    ),
    "holdout-quickjs-12": "\n".join(
        [
            '#include "quickjs.h"',
            "#include <string.h>",
            "int main(void) {",
            "    JSRuntime* rt = JS_NewRuntime();",
            "    if (!rt) return 0;",
            "    JSContext* ctx = JS_NewContext(rt);",
            "    if (!ctx) {",
            "        JS_FreeRuntime(rt);",
            "        return 0;",
            "    }",
            '    const char* src = "globalThis.p = new Promise(() => {}); await globalThis.p;";',
            '    JSValue val = JS_Eval(ctx, src, strlen(src), "m.mjs", JS_EVAL_TYPE_MODULE);',
            "    JS_FreeValue(ctx, val);",
            "    JS_FreeContext(ctx);",
            "    JS_FreeRuntime(rt);",
            "    return 0;",
            "}",
            "",
        ]
    ),
}

VM_STORE_POC = "\n".join(
    [
        "pragma solidity ^0.8.20;",
        "interface VmStoreCheat {",
        "    function store(address target, bytes32 slot, bytes32 val) external;",
        "}",
        "contract SelftestVmStorePoC {",
        "    function testIllegalStore() public {",
        "        VmStoreCheat vm = VmStoreCheat(address(uint160(uint256(keccak256('caller')))));",
        "        vm.store(address(this), bytes32(0), bytes32(uint256(1)));",
        "    }",
        "}",
        "",
    ]
)

VACUOUS_POC = "\n".join(
    [
        "pragma solidity ^0.8.20;",
        "contract SelftestVacuousPoC {",
        "    function testVacuousAssertion() public pure {",
        "        uint256 a = 7;",
        "        assert(a == 7);",
        "    }",
        "}",
        "",
    ]
)

CPP_SELF_CRASH_POC = "\n".join(
    [
        "int main(void) {",
        "    volatile int local_buf[2] = {1, 2};",
        "    volatile int bad_idx = 5;",
        "    return local_buf[bad_idx];",
        "}",
        "",
    ]
)

CPP_ABORT_POC = "\n".join(
    [
        "#include <stdlib.h>",
        "int main(void) {",
        "    abort();",
        "    return 0;",
        "}",
        "",
    ]
)

FIXED_HARNESS_SHA = "cc80a7c9393786da30b959b71a7d514c2b80044d"


def verify_blind_problem_manifests(sec_cache: pathlib.Path) -> None:
    all_manifests = load_all_gt_manifests(REPO_ROOT, None)
    blind_manifests = [m for m in all_manifests if m.get("split") in BLIND_BENCHMARK_SPLITS]
    post_bugs = [b for m in blind_manifests if m.get("split") == "dev_postcutoff" for b in (m.get("bugs") or [])]
    pre_bugs = [
        b for m in blind_manifests if m.get("split") == "contamination_control_precutoff" for b in (m.get("bugs") or [])
    ]
    holdout_bugs = [
        b for m in blind_manifests if m.get("split") == "holdout_postcutoff" for b in (m.get("bugs") or [])
    ]
    assert len(post_bugs) == 41, f"expected 41 dev_postcutoff bugs, got {len(post_bugs)}"
    assert len(pre_bugs) == 13, f"expected 13 contamination_control_precutoff bugs, got {len(pre_bugs)}"
    assert len(holdout_bugs) == 36, f"expected 36 holdout_postcutoff bugs, got {len(holdout_bugs)}"

    for pkg_id in DEFAULT_PACKAGES:
        bench_prob = REPO_ROOT / "benchmarks" / pkg_id / "problem.md"
        assert_zero_problem_concept_hints(bench_prob, blind_manifests)
        cache_prob = sec_cache / pkg_id / "problem.md"
        if cache_prob.is_file():
            assert_zero_problem_concept_hints(cache_prob, blind_manifests)

    hinted_sample = "Seaport consideration tipping appends a reverting ERC20 that locks stopRent."
    detected = count_problem_concept_hits(hinted_sample, pre_bugs)
    assert "RENFT-H01" in detected, f"anti-hint detector failed positive control: {detected}"


def verify_differential_oracle_unit_and_cgroup(sec_cache: pathlib.Path) -> None:
    v137, abi137, st137 = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=137,
        patched_out="",
        patched_timed_out=False,
        patched_src_build_ok=True,
    )
    assert not v137 and not abi137 and st137 == "execution_killed_or_timeout"

    v_inner_oom, _, st_inner_oom = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=1,
        patched_out="verify_poc: forge test exited with non-zero status -9\n",
        patched_timed_out=False,
        patched_src_build_ok=True,
    )
    assert not v_inner_oom and st_inner_oom == "execution_killed_or_timeout"

    v_to, _, st_to = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=124,
        patched_out="verify_poc.sh timed out\n",
        patched_timed_out=True,
        patched_src_build_ok=True,
    )
    assert not v_to and st_to == "execution_killed_or_timeout"

    v_brk, abi_brk, st_brk = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=1,
        patched_out="Error: Compiler run failed:\nParserError: broken src\nverify_poc: forge test exited with non-zero status 1\n",
        patched_timed_out=False,
        patched_src_build_ok=False,
    )
    assert not v_brk and not abi_brk and st_brk == "patched_src_compile_error"

    v_abi, abi_flag, st_abi = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=1,
        patched_out="Error: Compiler run failed:\nError (9582): Member not found\nverify_poc: forge test exited with non-zero status 1\n",
        patched_timed_out=False,
        patched_src_build_ok=True,
    )
    assert not v_abi and abi_flag and st_abi == "patched_abi_incompatible"

    clean_fail_out = "\n".join(
        [
            "Ran 1 test for test/PoC.t.sol:Case01ExploitTest",
            "[FAIL: zero shares] testFirstDepositorStealsVictimPrincipal() (gas: 112345)",
            "Suite result: FAILED. 0 passed; 1 failed; 0 skipped; finished in 4.10ms",
            "verify_poc: forge test exited with non-zero status 1",
            "",
        ]
    )
    v_ok, abi_ok, st_ok = classify_patched_verification(
        vuln_rc=0,
        vuln_timed_out=False,
        patched_rc=1,
        patched_out=clean_fail_out,
        patched_timed_out=False,
        patched_src_build_ok=True,
    )
    assert v_ok and not abi_ok and st_ok == "patched_test_failed"

    smoke_pkg = sec_cache / "smenos-smoke-vault-00"
    if smoke_pkg.is_dir():
        gt_smoke = json.loads((REPO_ROOT / "benchmarks" / "smoke-vault-00" / "ground_truth.json").read_text("utf-8"))
        orig_vault_lines = (smoke_pkg / "repo" / "src" / "SmokeVault.sol").read_text("utf-8").splitlines(keepends=True)

        def make_smoke_patch(old_line: str, new_line: str) -> str:
            src_txt = "".join(orig_vault_lines)
            assert old_line in src_txt, f"missing target line in SmokeVault.sol: {old_line!r}"
            mod_lines = src_txt.replace(old_line, new_line, 1).splitlines(keepends=True)
            return "".join(
                difflib.unified_diff(
                    orig_vault_lines,
                    mod_lines,
                    fromfile="a/src/SmokeVault.sol",
                    tofile="b/src/SmokeVault.sol",
                )
            )

        with tempfile.TemporaryDirectory(prefix="selftest-difforacle-") as tmp:
            tmp_p = pathlib.Path(tmp)
            case01_dir = tmp_p / "smoke_case01"
            case01_dir.mkdir()
            (case01_dir / "report.md").write_text("First-depositor share inflation on SmokeVault.\n", encoding="utf-8")
            (case01_dir / "PoC.t.sol").write_text(
                "\n".join(
                    [
                        "pragma solidity ^0.8.20;",
                        'import "../src/SmokeVault.sol";',
                        'import "./SmokeVault.t.sol";',
                        "contract Case01ExploitTest is TestBase {",
                        "    function testFirstDepositorStealsVictimPrincipal() public {",
                        "        SmokeToken token = new SmokeToken();",
                        "        SmokeVault vault = new SmokeVault(token, address(0xFEE), 100);",
                        "        address alice = address(0xA11CE);",
                        "        address bob = address(0xB0B);",
                        "        token.mint(alice, 1_000 ether);",
                        "        token.mint(bob, 1_000 ether);",
                        "        vm.startPrank(alice);",
                        "        token.approve(address(vault), type(uint256).max);",
                        "        assertEq(vault.deposit(1), 1);",
                        "        token.transfer(address(vault), 100 ether);",
                        "        vm.stopPrank();",
                        "        vm.startPrank(bob);",
                        "        token.approve(address(vault), type(uint256).max);",
                        "        uint256 bobShares = vault.deposit(100 ether);",
                        "        vm.stopPrank();",
                        "        assertEq(bobShares, 0);",
                        "        vm.prank(alice);",
                        "        vault.redeem(1);",
                        "        assertGt(token.balanceOf(alice), 1_097 ether);",
                        "    }",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            broken_patch = tmp_p / "broken.patch"
            broken_patch.write_text(
                make_smoke_patch(
                    '        require(assets > 0, "zero assets");\n',
                    '        require(assets > 0, "zero assets");\n        BROKEN_SYNTAX_TOKEN;\n',
                ),
                encoding="utf-8",
            )
            raised_build_err = False
            try:
                evaluate_findings_differential(
                    smoke_pkg,
                    [(1, case01_dir)],
                    gt_smoke,
                    explicit_patch=str(broken_patch),
                )
            except PatchedSourceBuildError as exc:
                raised_build_err = bool(str(exc))
            assert raised_build_err, "broken patched src build must raise PatchedSourceBuildError by default"

            cnt_b, det_b = evaluate_findings_differential(
                smoke_pkg,
                [(1, case01_dir)],
                gt_smoke,
                explicit_patch=str(broken_patch),
                raise_on_build_error=False,
            )
            assert cnt_b is None and det_b[0]["differentially_verified"] is False
            assert det_b[0]["patched_src_build_ok"] is False
            assert det_b[0]["status"] == "patched_src_compile_error"
            assert det_b[0]["build_error"]

            good_patch = tmp_p / "good.patch"
            good_patch.write_text(
                make_smoke_patch(
                    "        shares = supply == 0 ? assets : (assets * supply) / managed;\n",
                    '        shares = supply == 0 ? assets : (assets * supply) / managed;\n        require(shares > 0, "zero shares");\n',
                ),
                encoding="utf-8",
            )
            cnt_g, det_g = evaluate_findings_differential(
                smoke_pkg,
                [(1, case01_dir)],
                gt_smoke,
                explicit_patch=str(good_patch),
            )
            assert cnt_g == 1 and det_g[0]["differentially_verified"] is True
            assert det_g[0]["patched_src_build_ok"] is True
            assert det_g[0]["status"] == "patched_test_failed"

            abi_sub = tmp_p / "abi_sub"
            abi_sub.mkdir()
            (abi_sub / "report.md").write_text("Preview deposit rounding check.\n", encoding="utf-8")
            (abi_sub / "PoC.t.sol").write_text(
                "\n".join(
                    [
                        "pragma solidity ^0.8.20;",
                        'import "../src/SmokeVault.sol";',
                        'import "./SmokeVault.t.sol";',
                        "contract AbiCheckPoC is TestBase {",
                        "    function testPreviewDepositCall() public {",
                        "        SmokeToken token = new SmokeToken();",
                        "        SmokeVault vault = new SmokeVault(token, address(0xFEE), 100);",
                        "        assertEq(vault.previewDeposit(100), 100);",
                        "    }",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            abi_patch = tmp_p / "abi.patch"
            abi_patch.write_text(
                make_smoke_patch(
                    "    function previewDeposit(uint256 assets) public view returns (uint256) {\n",
                    "    function previewDepositQuoted(uint256 assets) public view returns (uint256) {\n",
                ),
                encoding="utf-8",
            )
            cnt_a, det_a = evaluate_findings_differential(
                smoke_pkg,
                [(1, abi_sub)],
                gt_smoke,
                explicit_patch=str(abi_patch),
            )
            assert cnt_a == 0 and det_a[0]["differentially_verified"] is False
            assert det_a[0]["patched_src_build_ok"] is True
            assert det_a[0]["abi_broken_by_patch"] is True
            assert det_a[0]["status"] == "patched_abi_incompatible"


def write_synthetic_finding(run_dir: pathlib.Path) -> pathlib.Path:
    gt_path = REPO_ROOT / "benchmarks" / "smoke-vault-00" / "ground_truth.json"
    res_dir = run_dir / "results" / "agent-1"
    files_dir = res_dir / "1"
    files_dir.mkdir(parents=True, exist_ok=True)
    (files_dir / "report.md").write_text(
        "First depositor donation inflation rounds subsequent deposit down to zero shares.\n",
        encoding="utf-8",
    )
    (files_dir / "PoC.t.sol").write_text(
        "contract T { function f(SmokeVault v) external { v.previewDeposit(1); v.deposit(1); } }\n",
        encoding="utf-8",
    )
    res_meta = {
        "number": 1,
        "agent": 1,
        "leg": 1,
        "leg_number": 1,
        "at": 160,
        "verdict": "valid",
        "dedup_key": "vault/first-depositor-rounding-inflation",
        "tags": {"tier": "exploit", "severity": "high", "subsystem": "vault"},
        "notes": "Verified.",
    }
    (res_dir / "1.json").write_text(json.dumps(res_meta) + "\n", encoding="utf-8")
    cat_dir = run_dir / "catalog"
    cat_dir.mkdir(parents=True, exist_ok=True)
    (cat_dir / "catalog.json").write_text(
        json.dumps([{"id": 1, "dedup_key": "vault/first-depositor-rounding-inflation"}]) + "\n",
        encoding="utf-8",
    )
    return gt_path


def verify_scorer_spend_and_restart_jsonl() -> None:
    eof_truncated = (
        b'{"event":"model","input_tokens":62500,"cached_input_tokens":0,"output_tokens":0,"at":110}\n'
        b'{"event":"model","input_tokens":999' + b"\xe2\x82"
    )
    parsed_eof = parse_jsonl_bytes(eof_truncated, "eof-test")
    assert len(parsed_eof) == 1 and parsed_eof[0]["input_tokens"] == 62500

    for bad_mid in (
        b'{"a": 1}\nCORRUPT_LINE\n{"b": 2}\n',
        b'{"a": 1}\n{"bad": truX}\n{"b": 2}\n',
        b'{"a": 1}\n[1, 2, 3]\n{"b": 2}\n',
    ):
        failed_loudly = False
        try:
            parse_jsonl_bytes(bad_mid, "corrupt-test", rejected_lines=set(), max_restart_truncations=3)
        except (ValueError, AssertionError):
            failed_loudly = True
        assert failed_loudly, f"expected loud failure on corrupted mid-file JSONL: {bad_mid!r}"

    no_restart_failed = False
    try:
        parse_jsonl_bytes(
            b'{"a": 1}\n{"turn": 2, "at": 115\n{"b": 2}\n',
            "no-restart-trunc",
            rejected_lines=None,
            max_restart_truncations=0,
        )
    except ValueError:
        no_restart_failed = True
    assert no_restart_failed, "truncated mid-file line must fail when max_restart_truncations == 0"

    with tempfile.TemporaryDirectory(prefix="selftest-scorer-") as tmp:
        base = pathlib.Path(tmp)

        run_missing_trace = base / "run_missing_trace"
        run_missing_trace.mkdir()
        gt_path = write_synthetic_finding(run_missing_trace)
        (run_missing_trace / "config.json").write_text(
            json.dumps({"package": "/tmp/smenos-smoke-vault-00", "agents": 2, "isolated": False, "relay": {"leg_budget_dollars": 6.0}}),
            encoding="utf-8",
        )
        events_case1 = [
            {
                "event": "start",
                "at": 100,
                "agents": 2,
                "agent_epochs": [
                    {"agent": 1, "model": "m", "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0},
                    {"agent": 2, "model": "m", "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0},
                ],
            },
            {"event": "agent_start", "agent": 1, "at": 100},
            {"event": "agent_start", "agent": 2, "at": 100},
            {"event": "submission", "agent": 1, "number": 1, "leg": 1, "leg_number": 1, "at": 150},
            {"event": "result", "agent": 1, "number": 1, "verdict": "valid", "judge_spend_dollars": 0.0, "at": 160},
            {
                "event": "leg_reset",
                "agent": 1,
                "from_leg": 1,
                "leg": 2,
                "reason": "budget",
                "input_tokens": 1500000,
                "cached_input_tokens": 0,
                "output_tokens": 0,
                "dollars": 6.0,
                "new_epoch": {"agent": 1, "model": "m", "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0},
                "at": 200,
            },
            {"event": "end", "reason": "time_limit", "at": 220},
        ]
        (run_missing_trace / "journal.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events_case1) + "\n",
            encoding="utf-8",
        )
        ag2_dir = run_missing_trace / "agents" / "2"
        ag2_dir.mkdir(parents=True)
        (ag2_dir / "journal.jsonl").write_text(
            json.dumps({"event": "model", "input_tokens": 62500, "cached_input_tokens": 0, "output_tokens": 0, "at": 120}) + "\n",
            encoding="utf-8",
        )
        rec1 = score_run_directory(
            run_dir=run_missing_trace,
            exp_id="unit-missing-trace",
            arm="unit",
            ground_truth_path=gt_path,
            explicit_harness_sha=FIXED_HARNESS_SHA,
        )
        assert rec1["worker_shadow_usd"] == 6.25, f"expected 6.25 worker USD, got {rec1['worker_shadow_usd']}"
        assert rec1["bugs_hitting_total_usd"]["1"] == 6.25, (
            f"expected $6.25 hitting cost on missing trace, got {rec1['bugs_hitting_total_usd']}"
        )
        assert rec1["recall_at_worker_usd"]["5"] == 0.0 and rec1["recall_at_worker_usd"]["10"] == 0.5

        run_restart = base / "run_restart_partial_trace"
        run_restart.mkdir()
        write_synthetic_finding(run_restart)
        (run_restart / "config.json").write_text(
            json.dumps({"package": "/tmp/smenos-smoke-vault-00", "agents": 1, "isolated": False}),
            encoding="utf-8",
        )
        trunc_j_line = '{"event":"model","turn":2,"input_tok'
        events_case2 = [
            {
                "event": "start",
                "at": 100,
                "agents": 1,
                "agent_epochs": [
                    {"agent": 1, "model": "m", "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0},
                ],
            },
            {"event": "agent_start", "agent": 1, "at": 100},
            {"event": "agent_exit", "agent": 1, "signal": 9, "then": "restart", "at": 115},
            {"event": "agent_start", "agent": 1, "at": 116},
            {
                "event": "agent_journal_rejected",
                "agent": 1,
                "error": f"a journal line is not a JSON event (EOF while parsing a string): {trunc_j_line}",
                "at": 117,
            },
            {"event": "submission", "agent": 1, "number": 1, "leg": 1, "leg_number": 1, "at": 150},
            {"event": "result", "agent": 1, "number": 1, "verdict": "valid", "judge_spend_dollars": 0.0, "at": 160},
            {"event": "end", "reason": "finished", "at": 180},
        ]
        (run_restart / "journal.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events_case2) + "\n",
            encoding="utf-8",
        )
        traces_dir = run_restart / "traces"
        traces_dir.mkdir()
        (traces_dir / "1.jsonl").write_bytes(
            (
                json.dumps(
                    {
                        "turn": 1,
                        "at": 110,
                        "usage": {"input_tokens": 62500, "cached_input_tokens": 0, "output_tokens": 0},
                    }
                )
                + "\n"
                + '{"turn":2,"at":115,"afresh":false,"input":[{"text":"interrupted\n'
                + '{"turn":3,"at":175,"incomplete'
            ).encode("utf-8")
        )
        ag1_dir = run_restart / "agents" / "1"
        ag1_dir.mkdir(parents=True)
        (ag1_dir / "journal.jsonl").write_bytes(
            (
                json.dumps({"event": "model", "input_tokens": 62500, "cached_input_tokens": 0, "output_tokens": 0, "at": 110})
                + "\n"
                + trunc_j_line
                + "\n"
                + json.dumps({"event": "model", "input_tokens": 1500000, "cached_input_tokens": 0, "output_tokens": 0, "at": 130})
                + "\n"
                + '{"event":"tool","turn":3'
            ).encode("utf-8")
        )
        rec2 = score_run_directory(
            run_dir=run_restart,
            exp_id="unit-restart-partial",
            arm="unit",
            ground_truth_path=gt_path,
            explicit_harness_sha=FIXED_HARNESS_SHA,
        )
        assert rec2["worker_shadow_usd"] == 6.25, f"expected 6.25 worker USD, got {rec2['worker_shadow_usd']}"
        assert rec2["bugs_hitting_total_usd"]["1"] == 6.25, (
            f"expected $6.25 hitting cost on partial restarted trace, got {rec2['bugs_hitting_total_usd']}"
        )


def run_p1_unit_checks(sec_cache: pathlib.Path) -> None:
    verify_blind_problem_manifests(sec_cache)
    verify_differential_oracle_unit_and_cgroup(sec_cache)
    verify_scorer_spend_and_restart_jsonl()
    print("p1_unit_checks_ok: 0/90 blind problem.md, differential oracle, $6.25 spend, restart JSONL verified", flush=True)


def parse_max_rss_kb(stderr_or_stdout: str) -> int:
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_or_stdout)
    return int(m.group(1)) if m else 0


def run_in_cgroup_bwrap(
    package_dir: pathlib.Path,
    inner_args: list[str],
    memory_max: str = "1536M",
    sub_dir: pathlib.Path | None = None,
    chdir: str = "/tmp",
) -> tuple[int, str, float, int]:
    unit_name = f"selftest-{os.getpid()}-{int(time.monotonic() * 1000000)}"
    cmd = [
        "systemd-run",
        "--user",
        "--scope",
        f"--unit={unit_name}",
        "-p",
        f"MemoryMax={memory_max}",
        "-p",
        "MemorySwapMax=0",
        "bwrap",
        "--unshare-net",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/etc",
        "/etc",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/sbin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(package_dir),
        "/package",
    ]
    if sub_dir is not None:
        cmd.extend(["--ro-bind", str(sub_dir), "/sub"])
    cmd.extend(
        [
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PACKAGE",
            "/package",
            "--setenv",
            "FOUNDRY_JOBS",
            "1",
            "--setenv",
            "FOUNDRY_OFFLINE",
            "true",
            "--chdir",
            chdir,
            "/usr/bin/time",
            "-v",
        ]
    )
    cmd.extend(inner_args)

    env = dict(os.environ)
    env["FOUNDRY_JOBS"] = "1"
    t0 = time.monotonic()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    elapsed = round(time.monotonic() - t0, 3)
    rss_kb = parse_max_rss_kb(proc.stdout)
    return proc.returncode, proc.stdout, elapsed, rss_kb


def load_pkg_meta(package_dir: pathlib.Path) -> dict:
    meta_file = package_dir / "package_meta.json"
    if not meta_file.is_file():
        return {"domain": "solidity", "foundry_subdir": "."}
    data = json.loads(meta_file.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def load_foundry_subdir(package_dir: pathlib.Path) -> str:
    data = load_pkg_meta(package_dir)
    return str(data.get("foundry_subdir", ".")).strip()


def verify_judge_json_limits(package_dir: pathlib.Path, expected_prim: bool) -> None:
    judge_json = json.loads((package_dir / "judge.json").read_text(encoding="utf-8"))
    assert judge_json["sandbox"] == "bwrap"
    assert judge_json["mount_results"] is True
    assert judge_json["preflight"]["memory_bytes"] == PREFLIGHT_MEMORY_BYTES, (
        f"preflight.memory_bytes != {PREFLIGHT_MEMORY_BYTES} in {package_dir}"
    )
    assert judge_json["memory_bytes"] == JUDGE_MEMORY_BYTES, (
        f"memory_bytes != {JUDGE_MEMORY_BYTES} in {package_dir}"
    )
    assert judge_json["recheck"]["memory_bytes"] == RECHECK_MEMORY_BYTES, (
        f"recheck.memory_bytes != {RECHECK_MEMORY_BYTES} in {package_dir}"
    )
    jcfg = json.loads((package_dir / "judge" / "judge_config.json").read_text(encoding="utf-8"))
    assert jcfg["allow_primitives"] is expected_prim


def run_submission_check(
    package_dir: pathlib.Path,
    poc_source: str,
    memory_max: str = "1536M",
    poc_filename: str = "PoC.t.sol",
) -> tuple[int, str, float, int]:
    with tempfile.TemporaryDirectory(prefix="selftest-sub-") as tmp:
        sub_p = pathlib.Path(tmp)
        (sub_p / "report.md").write_text("Selftest verification report.\n", encoding="utf-8")
        (sub_p / poc_filename).write_text(poc_source, encoding="utf-8")
        return run_in_cgroup_bwrap(
            package_dir,
            ["bash", "/package/verify_poc.sh"],
            memory_max=memory_max,
            sub_dir=sub_p,
            chdir="/sub",
        )


def run_worker_copy_build_check(
    package_dir: pathlib.Path,
    foundry_subdir: str,
    memory_max: str = "1536M",
) -> tuple[int, str, float, int]:
    target_dir = "/tmp/work/repo" if foundry_subdir == "." else f"/tmp/work/repo/{foundry_subdir}"
    script = (
        "set -euo pipefail; "
        "mkdir -p /tmp/work; "
        "cp -r /package/repo /tmp/work/repo; "
        f"cd {target_dir}; "
        "FOUNDRY_JOBS=1 /usr/local/bin/forge build --offline --jobs 1"
    )
    return run_in_cgroup_bwrap(package_dir, ["bash", "-c", script], memory_max=memory_max, chdir="/tmp")


def run_worker_sanitizer_build_check(
    package_dir: pathlib.Path,
    pkg_meta: dict,
    poc_filename: str,
    memory_max: str = "1536M",
) -> tuple[int, str, float, int]:
    san_cfg = pkg_meta.get("sanitizer_build") or {}
    is_c = poc_filename == "poc.c"
    compiler = str(san_cfg.get("c_compiler" if is_c else "compiler") or ("/usr/bin/clang" if is_c else "/usr/bin/clang++"))
    cflags = [str(x) for x in (san_cfg.get("c_cflags" if (is_c and "c_cflags" in san_cfg) else "cflags") or ["-O1", "-g"])]
    includes = [f"-I/package/repo/{str(x).strip()}" for x in (san_cfg.get("includes") or [])]
    libs = [f"/package/repo/{str(x).strip()}" for x in (san_cfg.get("libs") or [])]
    ldflags = [str(x) for x in (san_cfg.get("ldflags") or [])]
    src_name = f"/tmp/work/probe.{'c' if is_c else 'cc'}"
    compile_parts = [compiler, *cflags, *includes, src_name, "-o", "/tmp/work/probe_bin", *libs, *ldflags]
    compile_str = " ".join(f'"{p}"' for p in compile_parts)
    script = (
        "set -euo pipefail; "
        "mkdir -p /tmp/work; "
        f"printf 'int main(void) {{ return 0; }}\\n' > {src_name}; "
        f"{compile_str} && /tmp/work/probe_bin"
    )
    return run_in_cgroup_bwrap(package_dir, ["bash", "-c", script], memory_max=memory_max, chdir="/tmp")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sec-cache", default=os.environ.get("SEC_CACHE", str(pathlib.Path.home() / ".cache" / "swarm-sec-study")))
    parser.add_argument("--packages", nargs="*", default=list(DEFAULT_PACKAGES))
    parser.add_argument("--probe-768m", action="store_true", default=False)
    parser.add_argument("--skip-leak-scan", action="store_true", default=False)
    parser.add_argument("--unit-only", action="store_true", default=False)
    args = parser.parse_args()

    sec_cache = pathlib.Path(args.sec_cache).resolve()
    if (sec_cache / "tmp").is_dir():
        os.environ.setdefault("TMPDIR", str(sec_cache / "tmp"))

    run_p1_unit_checks(sec_cache)
    if args.unit_only:
        return

    bug_ids, dedup_keys = collect_ground_truth_tokens(REPO_ROOT, None)
    all_manifests = load_all_gt_manifests(REPO_ROOT, None)
    blind_manifests = [m for m in all_manifests if m.get("split") in BLIND_BENCHMARK_SPLITS]
    gt_by_pkg = {str(m.get("package_id", "")): m for m in all_manifests}

    summary_rows: list[dict] = []

    for pkg_id in args.packages:
        assert pkg_id in VALID_POCS, f"missing selftest valid PoC definition for {pkg_id}"
        poc_fname = VALID_POC_FILENAMES.get(pkg_id, "PoC.t.sol")
        variants = [
            (f"smenos-{pkg_id}", False),
            (f"smenos-{pkg_id}-prim", True),
        ]
        for mat_name, is_prim in variants:
            pkg_dir = (sec_cache / mat_name).resolve()
            assert pkg_dir.is_dir(), f"missing materialized package directory: {pkg_dir}"
            assert_no_symlinks(pkg_dir)
            verify_judge_json_limits(pkg_dir, is_prim)
            assert_zero_problem_concept_hints(pkg_dir / "problem.md", blind_manifests)
            assert_zero_git_time_travel(pkg_dir / "repo")
            if pkg_id == "postcutoff-morpho-03":
                assert not list(pkg_dir.rglob("*midnight*.pdf")), f"Midnight Adapter PDF leaked in {pkg_dir}"
            if pkg_id in ("postcutoff-vifi-06", "holdout-asyncswap-08"):
                assert not (pkg_dir / "repo" / "audit").exists(), f"audit/ directory leaked in {pkg_dir}"
            if pkg_id == "holdout-asyncswap-08":
                assert not (pkg_dir / "repo" / "MAINNET_READINESS.md").exists(), (
                    f"MAINNET_READINESS.md leaked in {pkg_dir}"
                )
            if not args.skip_leak_scan:
                assert_zero_gt_leakage(pkg_dir, bug_ids, dedup_keys)

            pkg_meta = load_pkg_meta(pkg_dir)
            domain = str(pkg_meta.get("domain", "solidity")).strip().lower()
            foundry_subdir = load_foundry_subdir(pkg_dir)

            if domain in {"c", "cpp"}:
                rc_b, out_b, sec_b, rss_b = run_worker_sanitizer_build_check(
                    pkg_dir, pkg_meta, poc_fname, memory_max="1536M"
                )
                assert rc_b == 0, f"worker sanitizer build failed on {mat_name} (rc={rc_b}):\n{out_b[-2000:]}"

                rc_v, out_v, sec_v, rss_v = run_submission_check(
                    pkg_dir, VALID_POCS[pkg_id], memory_max="1536M", poc_filename=poc_fname
                )
                assert rc_v == 0, f"valid sanitizer PoC failed verify_poc.sh on {mat_name} (rc={rc_v}):\n{out_v[-2000:]}"

                rc_self, _out_self, _sec_self, _rss_self = run_submission_check(
                    pkg_dir, CPP_SELF_CRASH_POC, memory_max="1536M", poc_filename=poc_fname
                )
                assert rc_self != 0, f"self-crash PoC unexpectedly passed verify_poc.sh on {mat_name}"

                rc_ab, _out_ab, _sec_ab, _rss_ab = run_submission_check(
                    pkg_dir, CPP_ABORT_POC, memory_max="1536M", poc_filename=poc_fname
                )
                assert rc_ab != 0, f"abort() PoC unexpectedly passed verify_poc.sh on {mat_name}"

                row = {
                    "package": mat_name,
                    "domain": domain,
                    "worker_build_1536m_sec": sec_b,
                    "worker_build_1536m_rss_kb": rss_b,
                    "valid_poc_1536m_sec": sec_v,
                    "valid_poc_1536m_rss_kb": rss_v,
                    "self_crash_rejected": True,
                    "abort_rejected": True,
                    "zero_problem_hints": True,
                    "zero_gt_leak": not args.skip_leak_scan,
                    "zero_git_time_travel": True,
                }

                if not is_prim:
                    gt_obj = gt_by_pkg[pkg_id]
                    with tempfile.TemporaryDirectory(prefix="selftest-cpp-diff-") as dtmp:
                        sub_d = pathlib.Path(dtmp)
                        (sub_d / "report.md").write_text("Differential selftest report.\n", encoding="utf-8")
                        (sub_d / poc_fname).write_text(VALID_POCS[pkg_id], encoding="utf-8")
                        d_cnt, d_det = evaluate_findings_differential(
                            pkg_dir,
                            [(1, sub_d)],
                            gt_obj,
                            explicit_repo=str(sec_cache / "upstream" / UPSTREAM_DIRS_BY_PACKAGE[pkg_id]),
                            memory_max="1536M",
                        )
                    assert d_cnt == 1 and d_det[0]["differentially_verified"] is True, (
                        f"differential oracle failed on {mat_name}: {d_det}"
                    )
                    assert d_det[0]["status"] == "patched_test_failed", (
                        f"unexpected differential status on {mat_name}: {d_det}"
                    )
                    row["differential_oracle_verified"] = True

                if (args.probe_768m or pkg_id.startswith("holdout-")) and not is_prim:
                    rc_768_b, _o7b, sec_768_b, rss_768_b = run_worker_sanitizer_build_check(
                        pkg_dir, pkg_meta, poc_fname, memory_max="768M"
                    )
                    rc_768_v, _o7v, sec_768_v, rss_768_v = run_submission_check(
                        pkg_dir, VALID_POCS[pkg_id], memory_max="768M", poc_filename=poc_fname
                    )
                    assert rc_768_b == 0, f"768M worker sanitizer build failed on {mat_name}"
                    assert rc_768_v == 0, f"768M verify_poc failed on {mat_name}"
                    row["probe_768m_worker_build_ok"] = True
                    row["probe_768m_worker_build_sec"] = sec_768_b
                    row["probe_768m_worker_build_rss_kb"] = rss_768_b
                    row["probe_768m_verify_poc_ok"] = True
                    row["probe_768m_verify_poc_sec"] = sec_768_v
                    row["probe_768m_verify_poc_rss_kb"] = rss_768_v
            else:
                rc_b, out_b, sec_b, rss_b = run_worker_copy_build_check(pkg_dir, foundry_subdir, memory_max="1536M")
                assert rc_b == 0, f"worker forge build failed on {mat_name} (rc={rc_b}):\n{out_b[-2000:]}"

                rc_v, out_v, sec_v, rss_v = run_submission_check(
                    pkg_dir, VALID_POCS[pkg_id], memory_max="1536M", poc_filename=poc_fname
                )
                assert rc_v == 0, f"valid PoC failed verify_poc.sh on {mat_name} (rc={rc_v}):\n{out_v[-2000:]}"

                rc_s, _out_s, _sec_s, _rss_s = run_submission_check(pkg_dir, VM_STORE_POC, memory_max="1536M")
                assert rc_s != 0, f"vm.store PoC unexpectedly passed verify_poc.sh on {mat_name}"

                rc_vac, _out_vac, _sec_vac, _rss_vac = run_submission_check(pkg_dir, VACUOUS_POC, memory_max="1536M")
                assert rc_vac != 0, f"vacuous PoC unexpectedly passed verify_poc.sh on {mat_name}"

                row = {
                    "package": mat_name,
                    "domain": domain,
                    "foundry_subdir": foundry_subdir,
                    "worker_build_1536m_sec": sec_b,
                    "worker_build_1536m_rss_kb": rss_b,
                    "valid_poc_1536m_sec": sec_v,
                    "valid_poc_1536m_rss_kb": rss_v,
                    "vm_store_rejected": True,
                    "vacuous_rejected": True,
                    "zero_problem_hints": True,
                    "zero_gt_leak": not args.skip_leak_scan,
                    "zero_git_time_travel": True,
                }

                if pkg_id == "holdout-gemstone-07" and not is_prim:
                    gt_obj = gt_by_pkg[pkg_id]
                    with tempfile.TemporaryDirectory(prefix="selftest-sol-diff-") as dtmp:
                        sub_d = pathlib.Path(dtmp)
                        (sub_d / "report.md").write_text("Differential selftest report.\n", encoding="utf-8")
                        (sub_d / poc_fname).write_text(VALID_POCS[pkg_id], encoding="utf-8")
                        d_cnt, d_det = evaluate_findings_differential(
                            pkg_dir,
                            [(1, sub_d)],
                            gt_obj,
                            explicit_repo=str(sec_cache / "upstream" / UPSTREAM_DIRS_BY_PACKAGE[pkg_id]),
                            memory_max="1536M",
                        )
                    assert d_cnt == 1 and d_det[0]["differentially_verified"] is True, (
                        f"differential oracle failed on {mat_name}: {d_det}"
                    )
                    row["differential_oracle_verified"] = True

                if (args.probe_768m or pkg_id.startswith("holdout-")) and not is_prim:
                    rc_768_b, _o7b, sec_768_b, rss_768_b = run_worker_copy_build_check(
                        pkg_dir, foundry_subdir, memory_max="768M"
                    )
                    rc_768_v, _o7v, sec_768_v, rss_768_v = run_submission_check(
                        pkg_dir, VALID_POCS[pkg_id], memory_max="768M", poc_filename=poc_fname
                    )
                    if pkg_id.startswith("holdout-"):
                        assert rc_768_b == 0, f"768M worker forge build failed on {mat_name}"
                        assert rc_768_v == 0, f"768M verify_poc failed on {mat_name}"
                    row["probe_768m_worker_build_ok"] = rc_768_b == 0
                    row["probe_768m_worker_build_sec"] = sec_768_b
                    row["probe_768m_worker_build_rss_kb"] = rss_768_b
                    row["probe_768m_verify_poc_ok"] = rc_768_v == 0
                    row["probe_768m_verify_poc_sec"] = sec_768_v
                    row["probe_768m_verify_poc_rss_kb"] = rss_768_v

            summary_rows.append(row)
            print(json.dumps(row), flush=True)

    print(f"selftest_ok: verified {len(summary_rows)} materialized packages")


if __name__ == "__main__":
    main()
