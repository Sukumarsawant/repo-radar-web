// Report templates, copied from reporadar/report.py so the two versions say the same thing.
export const T = {
  "en": {
    "summary": "{repo}: risk score {score}/100, verdict {verdict}. {n} dependencies scanned, {v} with known vulnerabilities.",
    "repo_archived": "The repository {repo} itself is archived on GitHub.",
    "repo_stale": "The repository {repo} has had no commit for {days} days.",
    "vuln": "{name} {version} has {n} known vulnerabilities; the worst is {vid} ({label}). {fix}",
    "vuln_one": "{name} {version} has 1 known vulnerability, {vid} ({label}). {fix}",
    "vuln_fix": "Upgrade to {fixed}.",
    "vuln_nofix": "No fixed version is published yet.",
    "malicious": "{name} {version} is listed as a malicious package ({vid}). Remove it now.",
    "notice": "{name} {version} is marked unmaintained by advisory {vid}.",
    "unresolved": "The installed version of {name} could not be worked out from {manifest}.",
    "unpinned": "{name} is not pinned in {manifest} (range {spec}), so installs can change without notice.",
    "plan_upgrade": "Upgrade {items}.",
    "plan_none": "No known vulnerabilities were found at the resolved versions; keep dependencies current.",
    "plan_pin": "Pin exact versions or commit a lockfile for the {n} unpinned or unresolved dependencies.",
    "plan_ci": "Run Repo Radar in CI on every pull request so new advisories are caught before merge.",
    "plan_remove": "Remove {items} now; they are listed as malicious packages.",
    "plan_bot": "Turn on automated dependency update pull requests so fixed versions arrive as they are published.",
    "arrow": "{name} to {fixed}",
    "and": " and "
  },
  "mr": {
    "summary": "{repo}: धोका गुण {score}/100, निष्कर्ष: {verdict}. {n} अवलंबने तपासली, त्यापैकी {v} मध्ये ज्ञात सुरक्षा त्रुटी आहेत.",
    "repo_archived": "{repo} हे रिपॉझिटरी GitHub वर संग्रहित (archived) आहे.",
    "repo_stale": "{repo} या रिपॉझिटरीमध्ये {days} दिवसांपासून एकही कमिट झालेला नाही.",
    "vuln": "{name} {version} मध्ये {n} ज्ञात सुरक्षा त्रुटी आहेत; सर्वात गंभीर {vid} ({label}) आहे. {fix}",
    "vuln_one": "{name} {version} मध्ये 1 ज्ञात सुरक्षा त्रुटी आहे: {vid} ({label}). {fix}",
    "vuln_fix": "{fixed} आवृत्तीवर अपग्रेड करा.",
    "vuln_nofix": "अद्याप दुरुस्त केलेली आवृत्ती प्रकाशित झालेली नाही.",
    "malicious": "{name} {version} हे दुर्भावनापूर्ण पॅकेज म्हणून नोंदलेले आहे ({vid}). ते लगेच काढून टाका.",
    "notice": "{name} {version} ला {vid} या सूचनेनुसार देखभाल नसलेले (unmaintained) म्हणून चिन्हांकित केले आहे.",
    "unresolved": "{manifest} मधून {name} ची इन्स्टॉल होणारी आवृत्ती ठरवता आली नाही.",
    "unpinned": "{manifest} मध्ये {name} ची आवृत्ती निश्चित केलेली नाही (श्रेणी {spec}); त्यामुळे इन्स्टॉल होणारी आवृत्ती न कळत बदलू शकते.",
    "plan_upgrade": "{items} अशी अपग्रेड करा.",
    "plan_none": "निश्चित केलेल्या आवृत्त्यांमध्ये कोणतीही ज्ञात त्रुटी सापडली नाही; अवलंबने अद्ययावत ठेवा.",
    "plan_pin": "आवृत्ती निश्चित नसलेल्या {n} अवलंबनांसाठी नेमक्या आवृत्त्या निश्चित करा किंवा lockfile कमिट करा.",
    "plan_ci": "प्रत्येक pull request वर CI मध्ये Repo Radar चालवा, म्हणजे नवीन त्रुटी merge होण्यापूर्वीच सापडतील.",
    "plan_remove": "{items} लगेच काढून टाका; ही दुर्भावनापूर्ण पॅकेजेस म्हणून नोंदलेली आहेत.",
    "plan_bot": "अवलंबनांच्या स्वयंचलित अपडेट pull requests सुरू करा, म्हणजे दुरुस्त आवृत्त्या प्रकाशित होताच मिळतील.",
    "arrow": "{name} ला {fixed} वर",
    "and": " आणि "
  }
};
export const SEV_MR = {"CRITICAL": "अतिगंभीर", "HIGH": "गंभीर", "MEDIUM": "मध्यम", "LOW": "कमी", "UNKNOWN": "अज्ञात"};
export const VERDICT = {"en": {"clean": "clean", "vulnerable": "vulnerable", "abandoned": "abandoned"}, "mr": {"clean": "स्वच्छ", "vulnerable": "असुरक्षित", "abandoned": "देखभाल बंद"}};
