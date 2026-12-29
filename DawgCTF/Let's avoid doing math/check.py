import re

try:
    with open('threat_depth_analysis.log', 'r', encoding='utf-8') as f:
        log_data = f.read()
except FileNotFoundError:
    exit()

pattern = r"Known Threat Depth:\s*(minor|medium|major)\s*Detected Threat Depth:\s*(minor|medium|major)"
matches = re.findall(pattern, log_data)
total_samples = len(matches)

stats = {
    'minor': {'TP': 0, 'FP': 0, 'FN': 0, 'TN': 0},
    'medium': {'TP': 0, 'FP': 0, 'FN': 0, 'TN': 0},
    'major': {'TP': 0, 'FP': 0, 'FN': 0, 'TN': 0}
}

for known, detected in matches:
    for category in stats.keys():
        if known == category and detected == category:
            stats[category]['TP'] += 1
        elif known != category and detected == category:
            stats[category]['FP'] += 1
        elif known == category and detected != category:
            stats[category]['FN'] += 1
        elif known != category and detected != category:
            stats[category]['TN'] += 1

results = []
for category in ['minor', 'medium', 'major']:
    tp = stats[category]['TP']
    tn = stats[category]['TN']
    fp = stats[category]['FP']
    fn = stats[category]['FN']
    
    # Class Accuracy = (TP + TN) / Total
    class_acc = (tp + tn) / total_samples
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0
    
    results.extend([class_acc, fpr, fnr])

formatted_results = ",".join([str(val) for val in results])
print(f"Flag: DawgCTF{{{formatted_results}}}")