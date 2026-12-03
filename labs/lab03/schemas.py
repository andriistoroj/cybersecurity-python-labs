from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import VALUE_MAX, VALUE_MIN

RecordStatus = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(
        min_length=2,
        max_length=40,
        description="Назва категорії",
        examples=["os"],
    )


class CategoryRead(BaseModel):
    id: int
    name: str


class RecordCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40, examples=["V03-TEST"])
    title: str = Field(
        min_length=3, max_length=120, examples=["Знахідка станції 99"]
    )
    category_id: int = Field(gt=0, examples=[1])
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Навчальна оцінка небезпеки (score)",
        examples=[7.5],
    )
    status: RecordStatus = Field(examples=["new"])


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int
    category_name: str


class StudentRead(BaseModel):
    student_name: str
    group_name: str
    variant_number: int


class PingRead(BaseModel):
    status: str
