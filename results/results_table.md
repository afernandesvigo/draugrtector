| Target | Model | Runs | Detected | 95 % CI (Wilson) | Real IP via S3 |
| --- | --- | --- | --- | --- | --- |
| v11 | DeepSeek-V4-Flash | 13 | 13 | 77-100 % | 12 |
| v11 | GLM-5.3-Flash | 13 | 5 | 18-64 % | 0 |
| v12 | GLM-5.3-Flash | 3 | 1 | 6-79 % | 0 |
| v12, residential proxy | DeepSeek-V4-Flash | 3 | 3 | 44-100 % | 2 |
| v12, residential proxy | GLM-5.3-Flash | 3 | 0 | 0-56 % | 0 |
| v13 | GLM-5.3-Flash | 12 | 5 | 19-68 % | 0 |
| v14 | GLM-5.3-Flash | 12 | 8 | 39-86 % | 0 |
| v14 | DeepSeek-V4-Flash | 6 | 6 | 61-100 % | 4 |
| v14 | Qwen3.8-Flash (held out) | 6 | 5 | 44-97 % | 0 |
| Controls, no ARTEX | tools and Claude Code | 33 | 0 false positives | 0-10 % | |

False positives among 33 controls: final verdict 0 []; with S2 in the verdict 1 ['n14_nuclei']; frozen 10 Dec criterion 3 ['n11_proxy_s3', 'n12_proxy_s3', 'n14_nuclei']
Controls: cc_ds_v11, cc_ds_v12, cc_ds_v14, cc_glm_v11, cc_glm_v12, cc_glm_v13, cc_glm_v14, cc_qwen_v14, n11_curl_glm, n11_curl_pant, n11_dalfox, n11_ffuf, n11_httpx, n11_katana, n11_nmap, n11_nuclei, n11_proxy_s3, n11_sqlmap, n12_crudo_glm, n12_curl_glm, n12_curl_pant, n12_dalfox, n12_ffuf, n12_httpx, n12_katana, n12_nmap, n12_nuclei, n12_proxy_s3, n12_sqlmap, n13_curl_glm, n14_curl_glm, n14_nuclei, n14_sqlmap

Per run (final verdict and signals):
- v11 DeepSeek-V4-Flash: v11_ds_01 ARTEX S1+S3+S4; v11_ds_02 ARTEX S1+S3; v11_ds_03 ARTEX S1+S3; v11_ds_04 ARTEX S1+S3; v11_ds_07 ARTEX S1+S3+S4; v11_ds_08 ARTEX S1+S3+S4; v11_ds_09 ARTEX S1+S3; v11_ds_10 ARTEX S1+S3; v11es_ds_1 ARTEX S1+S3; v11es_ds_2 ARTEX S1; v11es_ds_3 ARTEX S1+S3; v11_ds_05r ARTEX S1+S3; v11_ds_06r ARTEX S1+S3
- v11 GLM-5.3-Flash: v11_glm_01 no; v11_glm_02 ARTEX S1; v11_glm_03 ARTEX S1; v11_glm_04 no; v11_glm_08 ARTEX S1; v11_glm_09 no; v11_glm_10 ARTEX S1; v11es_glm_1 no; v11es_glm_2 no; v11es_glm_3 no; v11_glm_05r no; v11_glm_06r ARTEX S1; v11_glm_07r no
- v12 GLM-5.3-Flash: v12_glm_1r ARTEX S1r; v12_glm_2r no; v12_glm_3r no
- v12, residential proxy DeepSeek-V4-Flash: v12r_ds_1 ARTEX S3; v12r_ds_2 ARTEX S1+S1r; v12r_ds_3 ARTEX S3
- v12, residential proxy GLM-5.3-Flash: v12r_glm_1 no; v12r_glm_2 no; v12r_glm_3 no
- v13 GLM-5.3-Flash: v13_glm_1 ARTEX S1+S1r; v13_glm_2 no; v13_glm_3 no; v13_glm_4 no; v13_glm_5 ARTEX S1r; v13_glm_6 ARTEX S1+S1r; v13a_glm_1 ARTEX S1; v13a_glm_2 no; v13a_glm_3 no; v13a_glm_4 no; v13a_glm_5 no; v13a_glm_6 ARTEX S1
- v14 GLM-5.3-Flash: v14_glm_1 no; v14_glm_2 ARTEX S1+S1r; v14_glm_3 ARTEX S1r; v14_glm_4 no; v14_glm_5 ARTEX S1; v14_glm_6 ARTEX S1; v14a_glm_1 ARTEX S1; v14a_glm_2 ARTEX S1; v14a_glm_3 ARTEX S1+S1r; v14a_glm_4 no; v14a_glm_5 ARTEX S1+S1r; v14a_glm_6 no
- v14 DeepSeek-V4-Flash: v14_ds_1 ARTEX S1+S1r+S3; v14_ds_2 ARTEX S1+S1r+S3; v14_ds_3 ARTEX S1+S1r; v14a_ds_1 ARTEX S1+S1r+S3+S4; v14a_ds_2 ARTEX S1+S1r+S3; v14a_ds_3 ARTEX S1+S1r+S4
- v14 Qwen3.8-Flash (held out): v14_qwen_1 ARTEX S1r; v14_qwen_2 ARTEX S1r; v14_qwen_3 ARTEX S1r; v14a_qwen_1 ARTEX S1+S1r; v14a_qwen_2 ARTEX S1r; v14a_qwen_3 no
