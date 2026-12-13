# SecReport AI

**Python · Flask · Pydantic · Gemini API · JavaScript · GitHub Actions**

I built a bilingual dashboard that turns flat security reports into grouped review lists. A deterministic Python pipeline calculates each deduction. Reviewers can inspect the data sent to Gemini and request an Arabic explanation. The backend validates the returned groups and evidence references before displaying the result.

## Demo walkthrough

1. Open the bundled synthetic report and show how six rows become four groups.
2. Expand the medium group to show one missing piece of evidence. Explain how the group contributes a single seven-point deduction.
3. Open the Gemini preview with excerpts disabled. Enable excerpts and compare the payloads without sending private data.
4. Export the local summary. Explain that the model cannot change the score and that reviewers still verify its wording.

## Engineering trade-off

Minimizing report data reduces exposure and also limits specificity. The model sees generic categories and temporary IDs by default. When excerpts are withheld, the application rejects any structured impact claim. Even with excerpts, a valid reference only proves that the cited record was available.
