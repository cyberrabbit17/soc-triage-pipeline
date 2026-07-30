"""JSONL writers. One line per record, using Pydantic's own JSON serialization
so datetimes/enums come out consistently without hand-rolled encoders."""


def write_jsonl(records, path):
    with open(path, "w") as f:
        for r in records:
            f.write(r.model_dump_json() + "\n")
    print(f"wrote {len(records)} records to {path}")
